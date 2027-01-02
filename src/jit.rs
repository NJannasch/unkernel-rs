//! Cranelift-backed `kw_host_jit_*` implementation for `unkernel`'s `kwemu` aarch64 JIT.
//!
//! Each compiled ARM64 basic block is emitted by the guest kernel as a tiny Wasm module
//! importing `env.memory` and `env.table` and exporting function `f`. We compile each block
//! once per vCPU via `wasmtime::Module::new` and share it across that CPU's per-task
//! `Store`s using a lock-free epoch check on task resume.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use wasmtime::{
    AsContextMut, Engine, Extern, Instance, Module, Ref, Result, SharedMemory, Table, Val,
    format_err,
};

// Matches upstream `JitHost` capability bitmask (`core.mjs`)
const CAP_AVAILABLE: i32 = 1;
const CAP_MEM32: i32 = 2;
const CAP_SHARED: i32 = 8;
const CAP_TABLE: i32 = 16;
const CAP_SIMD: i32 = 32;
const WARM_FLAG: i32 = 1;
pub(crate) const MAX_JIT_MODULE_BYTES: usize = 64 * 1024;
const MAX_JIT_FUNCTIONS: u32 = 8;
const MAX_JIT_ATTEMPTS: usize = 262_144;
const MAX_JIT_INPUT_BYTES: usize = 256 << 20;
const MAX_JIT_NATIVE_BYTES: usize = 192 << 20;
const MAX_JIT_LIVE_INSTANCES: usize = 262_144;
const MAX_CACHED_MODULES: usize = 16_384;

/// Runtime statistics for `kwemu` -> Cranelift dynamic guest block compilation.
#[derive(Debug, Clone, Default, Serialize)]
pub struct JitStats {
    pub enabled: bool,
    pub requested: bool,
    pub compiled: u64,
    pub live: u64,
    pub max_live: u64,
    pub freed: u64,
    pub failed: u64,
    pub compile_ms: f64,
    pub max_compile_ms: f64,
    pub bytes: u64,
}

impl std::iter::Sum for JitStats {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::default(), |mut all, cpu| {
            all.enabled |= cpu.enabled;
            all.requested |= cpu.requested;
            all.compiled += cpu.compiled;
            all.live += cpu.live;
            all.max_live += cpu.max_live;
            all.freed += cpu.freed;
            all.failed += cpu.failed;
            all.compile_ms += cpu.compile_ms;
            all.max_compile_ms = all.max_compile_ms.max(cpu.max_compile_ms);
            all.bytes += cpu.bytes;
            all
        })
    }
}

struct JitSlotEntry {
    epoch: u64,
    module: Option<Module>, // None = freed, restore original table entry
}

struct JitInner {
    slots: HashMap<u32, JitSlotEntry>,
    live_slots: usize,
    stats: JitStats,
}

struct CachedModule {
    module: Module,
    native_bytes: usize,
    last_used: u64,
}

#[derive(Default)]
pub(crate) struct JitBudget {
    attempts: usize,
    input_bytes: usize,
    native_bytes: usize,
    instances: usize,
    cache_clock: u64,
    module_cache: HashMap<[u8; 32], CachedModule>,
}

impl JitBudget {
    fn accepts(&self, len: usize) -> bool {
        len > 0
            && len <= MAX_JIT_MODULE_BYTES
            && self.attempts < MAX_JIT_ATTEMPTS
            && len <= MAX_JIT_INPUT_BYTES.saturating_sub(self.input_bytes)
            && self.instances < MAX_JIT_LIVE_INSTANCES
    }

    fn instance(&mut self) -> bool {
        if self.instances >= MAX_JIT_LIVE_INSTANCES {
            return false;
        }
        self.instances += 1;
        true
    }

    fn release_instances(&mut self, count: usize) {
        self.instances = self.instances.saturating_sub(count);
    }

    fn lookup_cached(&mut self, hash: &[u8; 32]) -> Option<Module> {
        let clock = self.cache_clock.wrapping_add(1);
        self.cache_clock = clock;
        if let Some(entry) = self.module_cache.get_mut(hash) {
            entry.last_used = clock;
            return Some(entry.module.clone());
        }
        None
    }

    fn insert_cached(&mut self, hash: [u8; 32], module: Module, bytes: usize) -> Result<()> {
        if bytes > MAX_JIT_NATIVE_BYTES {
            return Err(format_err!("guest JIT module exceeds native budget"));
        }
        if let Some(existing) = self.module_cache.get_mut(&hash) {
            let clock = self.cache_clock.wrapping_add(1);
            self.cache_clock = clock;
            existing.last_used = clock;
            return Ok(());
        }
        while !self.module_cache.is_empty()
            && (self.module_cache.len() >= MAX_CACHED_MODULES
                || self.native_bytes.saturating_add(bytes) > MAX_JIT_NATIVE_BYTES)
        {
            let oldest_key = self
                .module_cache
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(&k, _)| k);
            if let Some(k) = oldest_key {
                if let Some(evicted) = self.module_cache.remove(&k) {
                    self.native_bytes = self.native_bytes.saturating_sub(evicted.native_bytes);
                }
            } else {
                break;
            }
        }
        if self.native_bytes.saturating_add(bytes) > MAX_JIT_NATIVE_BYTES {
            return Err(format_err!("guest JIT budget exhausted"));
        }
        let clock = self.cache_clock.wrapping_add(1);
        self.cache_clock = clock;
        self.native_bytes += bytes;
        self.module_cache.insert(
            hash,
            CachedModule {
                module,
                native_bytes: bytes,
                last_used: clock,
            },
        );
        Ok(())
    }
}

/// JIT table synchronized across one vCPU's kernel task `Store`s via `epoch`.
pub struct SharedJitState {
    enabled: bool,
    budget: Arc<Mutex<JitBudget>>,
    epoch: AtomicU64,
    inner: Mutex<JitInner>,
}

/// Per-task (`Store`-local) mirror of `__indirect_function_table` JIT slots.
#[derive(Default)]
pub struct TaskJitState {
    pub table: Option<Table>,
    saved_originals: HashMap<u32, Ref>,
    synced_epoch: u64,
    budget: Option<Arc<Mutex<JitBudget>>>,
    live_instances: usize,
}

impl TaskJitState {
    fn record_instance(&mut self, budget: &Arc<Mutex<JitBudget>>) {
        if self.budget.is_none() {
            self.budget = Some(Arc::clone(budget));
        }
        self.live_instances += 1;
    }
}

impl Drop for TaskJitState {
    fn drop(&mut self) {
        if self.live_instances > 0
            && let Some(budget) = &self.budget
            && let Ok(mut b) = budget.lock()
        {
            b.release_instances(self.live_instances);
        }
    }
}

impl SharedJitState {
    pub fn new(enabled: bool) -> Self {
        Self::with_budget(enabled, Arc::default())
    }

    pub(crate) fn with_budget(enabled: bool, budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            enabled,
            budget,
            epoch: AtomicU64::new(0),
            inner: Mutex::new(JitInner {
                slots: HashMap::new(),
                live_slots: 0,
                stats: JitStats {
                    enabled,
                    ..Default::default()
                },
            }),
        }
    }

    pub(crate) fn accepts(&self, len: usize) -> bool {
        self.enabled && self.budget.lock().unwrap().accepts(len)
    }

    pub fn stats(&self) -> JitStats {
        self.inner.lock().unwrap().stats.clone()
    }

    /// Return the `kw_host_jit_caps()` bitmask.
    pub fn caps(&self, has_table: bool, memory64: bool) -> i32 {
        let mut inner = self.inner.lock().unwrap();
        inner.stats.requested = true;
        if !self.enabled || !has_table {
            return 0;
        }
        CAP_AVAILABLE | if memory64 { 0 } else { CAP_MEM32 } | CAP_SHARED | CAP_TABLE | CAP_SIMD
    }

    /// Lock-free fast-path check; instantiates any newly compiled/freed JIT slots into `store`.
    pub fn sync_task<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let current_epoch = self.epoch.load(Ordering::Acquire);
        if task_jit.synced_epoch == current_epoch {
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.synced_epoch = current_epoch;
            return Ok(());
        };

        // Collect updates newer than task_jit.synced_epoch while holding the lock briefly
        let updates: Vec<(u32, Option<Module>)> = {
            let inner = self.inner.lock().unwrap();
            inner
                .slots
                .iter()
                .filter(|(_, e)| e.epoch > task_jit.synced_epoch)
                .map(|(&slot, e)| (slot, e.module.clone()))
                .collect()
        };

        for (slot, maybe_mod) in updates {
            let idx = slot as u64;
            if idx >= table.size(&store) {
                continue;
            }
            match maybe_mod {
                Some(module) => {
                    // JIT is an optional speedup: if instantiation fails (e.g. Store instance cap),
                    // keep the safe interpreter fallback entry rather than trapping the kernel task.
                    if self.budget.lock().unwrap().instance() {
                        match instantiate_jit_module(&mut store, engine, memory, table, &module) {
                            Ok(func) => {
                                task_jit.record_instance(&self.budget);
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                let _ = table.set(&mut store, idx, Ref::Func(Some(func)));
                            }
                            Err(_) => {
                                self.budget.lock().unwrap().release_instances(1);
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {
                    if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
            }
        }
        task_jit.synced_epoch = current_epoch;
        Ok(())
    }

    /// Compile a guest-emitted Wasm module for `slot` and install it into the current task + shared cache.
    #[allow(clippy::too_many_arguments)]
    pub fn compile<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        if !self.enabled {
            return -1;
        }
        {
            let mut budget = self.budget.lock().unwrap();
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.attempts += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let t0 = Instant::now();
        let res = (|| -> Result<()> {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = slot as u64;
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            // Ensure current task is synced before bumping epoch
            self.sync_task(&mut store, engine, memory, task_jit)?;

            let hash: [u8; 32] = Sha256::digest(wasm_bytes).into();
            let cached_mod = self.budget.lock().unwrap().lookup_cached(&hash);
            let module = match cached_mod {
                Some(m) => {
                    if !self.budget.lock().unwrap().instance() {
                        return Err(format_err!("guest JIT instance budget exhausted"));
                    }
                    m
                }
                None => {
                    validate_jit_wasm(wasm_bytes)?;
                    let m = Module::new(engine, wasm_bytes)?;
                    let image = m.image_range();
                    let bytes = (image.end as usize).saturating_sub(image.start as usize);
                    let mut budget = self.budget.lock().unwrap();
                    if !budget.instance() {
                        return Err(format_err!("guest JIT instance budget exhausted"));
                    }
                    if let Err(e) = budget.insert_cached(hash, m.clone(), bytes) {
                        budget.release_instances(1);
                        return Err(e);
                    }
                    m
                }
            };
            let func = match instantiate_jit_module(&mut store, engine, memory, table, &module) {
                Ok(f) => {
                    task_jit.record_instance(&self.budget);
                    f
                }
                Err(e) => {
                    self.budget.lock().unwrap().release_instances(1);
                    return Err(e);
                }
            };

            if (flags & WARM_FLAG) != 0 {
                let ty = func.ty(&store);
                let args: Vec<Val> = ty
                    .params()
                    .map(|p| match p {
                        wasmtime::ValType::I32 => Val::I32(0),
                        wasmtime::ValType::I64 => Val::I64(0),
                        wasmtime::ValType::F32 => Val::F32(0),
                        wasmtime::ValType::F64 => Val::F64(0),
                        _ => Val::I64(0),
                    })
                    .collect();
                let mut results = vec![Val::I64(0); ty.results().len()];
                let _ = func.call(&mut store, &args, &mut results);
            }

            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let new_epoch = {
                let mut inner = self.inner.lock().unwrap();
                let next_ep = self.epoch.load(Ordering::Relaxed) + 1;
                let was_live = inner.slots.get(&slot).is_some_and(|e| e.module.is_some());
                if was_live {
                    inner.stats.freed += 1;
                } else {
                    inner.live_slots += 1;
                }
                inner.slots.insert(
                    slot,
                    JitSlotEntry {
                        epoch: next_ep,
                        module: Some(module),
                    },
                );
                inner.stats.compiled += 1;
                inner.stats.bytes += wasm_bytes.len() as u64;
                inner.stats.compile_ms += ms;
                if ms > inner.stats.max_compile_ms {
                    inner.stats.max_compile_ms = ms;
                }
                inner.stats.live = inner.live_slots as u64;
                if inner.stats.live > inner.stats.max_live {
                    inner.stats.max_live = inner.stats.live;
                }
                self.epoch.store(next_ep, Ordering::Release);
                next_ep
            };
            task_jit.synced_epoch = new_epoch;
            Ok(())
        })();

        match res {
            Ok(()) => 0,
            Err(_) => {
                let mut inner = self.inner.lock().unwrap();
                inner.stats.failed += 1;
                -1
            }
        }
    }

    /// Free `slot`, restoring the saved fallback entry in this task and marking it freed globally.
    pub fn free<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        task_jit: &mut TaskJitState,
        slot: u32,
    ) {
        if !self.enabled {
            return;
        }
        if let Some(table) = task_jit.table
            && let Some(orig) = task_jit.saved_originals.remove(&slot)
        {
            let _ = table.set(&mut store, slot as u64, orig);
        }
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.slots.get_mut(&slot)
            && entry.module.is_some()
        {
            let next_ep = self.epoch.load(Ordering::Relaxed) + 1;
            entry.module = None;
            entry.epoch = next_ep;
            inner.live_slots = inner.live_slots.saturating_sub(1);
            inner.stats.freed += 1;
            inner.stats.live = inner.live_slots as u64;
            self.epoch.store(next_ep, Ordering::Release);
            task_jit.synced_epoch = next_ep;
        }
    }
}

fn validate_jit_wasm(wasm_bytes: &[u8]) -> Result<()> {
    use wasmparser::{Operator, Parser, Payload};

    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
        return Err(format_err!(
            "JIT module size {} exceeds limit {}",
            wasm_bytes.len(),
            MAX_JIT_MODULE_BYTES
        ));
    }

    let mut defined_functions: u32 = 0;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload? {
            Payload::MemorySection(_) => {
                return Err(format_err!("JIT module must not define local memories"));
            }
            Payload::TableSection(_) => {
                return Err(format_err!("JIT module must not define local tables"));
            }
            Payload::ElementSection(_) => {
                return Err(format_err!("JIT module must not define element segments"));
            }
            Payload::DataCountSection { .. } => {
                return Err(format_err!(
                    "JIT module must not define a data count section"
                ));
            }
            Payload::DataSection(_) => {
                return Err(format_err!("JIT module must not define data segments"));
            }
            Payload::StartSection { .. } => {
                return Err(format_err!("JIT module must not define a start section"));
            }
            Payload::FunctionSection(reader) if reader.count() > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module defines {} functions (max {MAX_JIT_FUNCTIONS})",
                    reader.count()
                ));
            }
            Payload::CodeSectionStart { count, .. } if count > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module code section has {count} functions (max {MAX_JIT_FUNCTIONS})"
                ));
            }
            Payload::CodeSectionEntry(body) => {
                defined_functions = defined_functions.saturating_add(1);
                if defined_functions > MAX_JIT_FUNCTIONS {
                    return Err(format_err!(
                        "JIT module exceeds {MAX_JIT_FUNCTIONS} defined functions"
                    ));
                }
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    match ops.read()? {
                        Operator::MemoryGrow { .. } => {
                            return Err(format_err!("JIT module forbids memory.grow"));
                        }
                        Operator::TableGrow { .. } => {
                            return Err(format_err!("JIT module forbids table.grow"));
                        }
                        Operator::TableSet { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::TableFill { .. } => {
                            return Err(format_err!("JIT module forbids table mutation ops"));
                        }
                        Operator::MemoryAtomicWait32 { .. } => {
                            return Err(format_err!("JIT module forbids memory.atomic.wait32"));
                        }
                        Operator::MemoryAtomicWait64 { .. } => {
                            return Err(format_err!("JIT module forbids memory.atomic.wait64"));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn instantiate_jit_module<T: 'static>(
    mut store: impl AsContextMut<Data = T>,
    _engine: &Engine,
    memory: &SharedMemory,
    table: Table,
    module: &Module,
) -> Result<wasmtime::Func> {
    let mut imports = Vec::with_capacity(2);
    for imp in module.imports() {
        match (imp.module(), imp.name()) {
            ("env", "memory") => imports.push(Extern::SharedMemory(memory.clone())),
            ("env", "table") => imports.push(Extern::Table(table)),
            (m, n) => return Err(format_err!("unexpected jit import {m}.{n}")),
        }
    }
    let inst = Instance::new(&mut store, module, &imports)?;
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn vcpus_and_task_stores_share_cumulative_limits() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let first = SharedJitState::with_budget(true, budget.clone());
        let second = SharedJitState::with_budget(true, budget.clone());
        assert!(first.accepts(1));
        budget.lock().unwrap().attempts = MAX_JIT_ATTEMPTS;
        assert!(!second.accepts(1));
        let mut budget = budget.lock().unwrap();
        budget.instances = MAX_JIT_LIVE_INSTANCES - 1;
        assert!(budget.instance());
        assert!(!budget.instance());
    }

    #[test]
    fn task_jit_drop_releases_live_instance_budget() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        {
            let mut task_jit = TaskJitState::default();
            assert!(budget.lock().unwrap().instance());
            task_jit.record_instance(&budget);
            assert!(budget.lock().unwrap().instance());
            task_jit.record_instance(&budget);
            assert_eq!(budget.lock().unwrap().instances, 2);
        }
        assert_eq!(budget.lock().unwrap().instances, 0);
    }

    #[test]
    fn cross_vcpu_module_cache_deduplicates_and_evicts_by_budget() -> Result<()> {
        let engine = Engine::default();
        let wasm = build_test_module(1, false, false, false, &[wasm_encoder::Instruction::Nop]);
        let module = Module::new(&engine, &wasm)?;
        let hash: [u8; 32] = Sha256::digest(&wasm).into();

        let mut budget = JitBudget::default();
        assert!(budget.lookup_cached(&hash).is_none());
        budget.insert_cached(hash, module.clone(), 4096)?;
        assert_eq!(budget.native_bytes, 4096);
        assert!(budget.lookup_cached(&hash).is_some());

        // Inserting the exact same hash again must not double-charge native_bytes.
        budget.insert_cached(hash, module.clone(), 4096)?;
        assert_eq!(budget.native_bytes, 4096);
        assert_eq!(budget.module_cache.len(), 1);

        // Inserting a huge module triggers LRU eviction of the older entry.
        let other_hash = [0xAAu8; 32];
        budget.insert_cached(other_hash, module, MAX_JIT_NATIVE_BYTES - 1024)?;
        assert!(budget.lookup_cached(&hash).is_none());
        assert!(budget.lookup_cached(&other_hash).is_some());
        assert_eq!(budget.native_bytes, MAX_JIT_NATIVE_BYTES - 1024);
        Ok(())
    }

    fn build_test_module(
        num_funcs: u32,
        add_memory: bool,
        add_table: bool,
        add_start: bool,
        body_ops: &[wasm_encoder::Instruction<'_>],
    ) -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemoryType, Module, RefType, StartSection, TableSection,
            TableType, TypeSection, ValType,
        };

        let mut module = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        module.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            },
        );
        imports.import(
            "env",
            "table",
            TableType {
                element_type: RefType::FUNCREF,
                minimum: 1,
                maximum: None,
                table64: false,
                shared: false,
            },
        );
        module.section(&imports);

        let mut funcs = FunctionSection::new();
        for _ in 0..num_funcs {
            funcs.function(0);
        }
        module.section(&funcs);

        if add_table {
            let mut tables = TableSection::new();
            tables.table(TableType {
                element_type: RefType::FUNCREF,
                minimum: 1,
                maximum: None,
                table64: false,
                shared: false,
            });
            module.section(&tables);
        }

        if add_memory {
            let mut mems = wasm_encoder::MemorySection::new();
            mems.memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            module.section(&mems);
        }

        let mut exports = ExportSection::new();
        if num_funcs > 0 {
            exports.export("f", ExportKind::Func, 0);
        }
        module.section(&exports);

        if add_start && num_funcs > 0 {
            module.section(&StartSection { function_index: 0 });
        }

        let mut code = CodeSection::new();
        for i in 0..num_funcs {
            let mut f = Function::new(Vec::<(u32, ValType)>::new());
            if i == 0 {
                for op in body_ops {
                    f.instruction(op);
                }
            }
            f.instruction(&Instruction::End);
            code.function(&f);
        }
        module.section(&code);
        let _ = EntityType::Global(wasm_encoder::GlobalType {
            val_type: ValType::I32,
            mutable: false,
            shared: false,
        });
        module.finish()
    }

    #[test]
    fn jit_validation_enforces_structural_and_opcode_invariants() {
        use wasm_encoder::{Instruction, MemArg};

        let valid = build_test_module(1, false, false, false, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&valid).is_ok());

        let max_funcs = build_test_module(8, false, false, false, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&max_funcs).is_ok());

        let too_many_funcs = build_test_module(9, false, false, false, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&too_many_funcs).is_err());

        let with_memory = build_test_module(1, true, false, false, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&with_memory).is_err());

        let with_table = build_test_module(1, false, true, false, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&with_table).is_err());

        let with_start = build_test_module(1, false, false, true, &[Instruction::Nop]);
        assert!(validate_jit_wasm(&with_start).is_err());

        let with_mem_grow = build_test_module(
            1,
            false,
            false,
            false,
            &[
                Instruction::I32Const(1),
                Instruction::MemoryGrow(0),
                Instruction::Drop,
            ],
        );
        assert!(validate_jit_wasm(&with_mem_grow).is_err());

        let with_table_grow = build_test_module(
            1,
            false,
            false,
            false,
            &[
                Instruction::RefNull(wasm_encoder::HeapType::Abstract {
                    shared: false,
                    ty: wasm_encoder::AbstractHeapType::Func,
                }),
                Instruction::I32Const(1),
                Instruction::TableGrow(0),
                Instruction::Drop,
            ],
        );
        assert!(validate_jit_wasm(&with_table_grow).is_err());

        let with_wait32 = build_test_module(
            1,
            false,
            false,
            false,
            &[
                Instruction::I32Const(0),
                Instruction::I32Const(0),
                Instruction::I64Const(-1),
                Instruction::MemoryAtomicWait32(MemArg {
                    offset: 0,
                    align: 2,
                    memory_index: 0,
                }),
                Instruction::Drop,
            ],
        );
        assert!(validate_jit_wasm(&with_wait32).is_err());

        let with_wait64 = build_test_module(
            1,
            false,
            false,
            false,
            &[
                Instruction::I32Const(0),
                Instruction::I64Const(0),
                Instruction::I64Const(-1),
                Instruction::MemoryAtomicWait64(MemArg {
                    offset: 0,
                    align: 3,
                    memory_index: 0,
                }),
                Instruction::Drop,
            ],
        );
        assert!(validate_jit_wasm(&with_wait64).is_err());

        let oversized = vec![0u8; MAX_JIT_MODULE_BYTES + 1];
        assert!(validate_jit_wasm(&oversized).is_err());

        // Data segment writing into shared memory must be rejected.
        {
            use wasm_encoder::{
                CodeSection, ConstExpr, DataSection, ExportKind, ExportSection, Function,
                FunctionSection, Module, TypeSection,
            };
            let mut m = Module::new();
            let mut types = TypeSection::new();
            types.ty().function([], []);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("f", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new(Vec::<(u32, wasm_encoder::ValType)>::new());
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            let mut data = DataSection::new();
            data.active(0, &ConstExpr::i32_const(0), [0xde, 0xad]);
            m.section(&data);
            assert!(validate_jit_wasm(&m.finish()).is_err());
        }
    }
}
