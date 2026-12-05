//! Host-side Virtual Machine Introspection (VMI) for the guest Linux kernel inside
//! `wasmtime::SharedMemory`.
//!
//! Dynamically auto-calibrates Linux `struct task_struct` field offsets (`comm`, `pid`, `tgid`,
//! `real_parent`) at boot from `swapper/0`, `kthreadd`, and kernel worker threads — requiring
//! **zero** guest agents, **zero** kernel patches, and **zero** hardcoded offsets.
//!
//! Because all inspection runs directly on `SharedMemory` in host Rust, guest `root` cannot
//! detect, forge, or silence process monitoring, and [`VmiTracker::active_processes`] works
//! even while the guest VM is completely frozen via [`crate::Vm::pause`].

use crate::monitor::{AuditEvent, Monitor, now_unix_ms};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use wasmtime::SharedMemory;

/// Guest Linux process metadata extracted directly from `struct task_struct` in `SharedMemory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub comm: String,
}

#[derive(Debug, Clone, Copy)]
pub struct TaskStructOffsets {
    pub comm_off: usize,
    pub pid_off: usize,
    pub tgid_off: usize,
    pub parent_off: usize,
    pub ptr_size: usize,
}

/// Untamperable host-side process tracker backed by `SharedMemory` introspection.
pub struct VmiTracker {
    memory: SharedMemory,
    memory_bytes: usize,
    current_task: AtomicU64,
    offsets: OnceLock<TaskStructOffsets>,
    state: Mutex<VmiState>,
}

struct VmiState {
    /// First task_struct ever switched away from (always `swapper/0`).
    swapper_addr: Option<usize>,
    /// Live `task_struct` addresses currently tracked by the cooperative scheduler.
    live_tasks: HashSet<usize>,
    /// Last emitted `(pid, comm)` per `task_struct` address (detects `fork` and `execve` comm updates).
    known_procs: HashMap<usize, (u32, String)>,
    /// Most recently scheduled userspace process (non-kthreadd child) for attributing workqueue I/O
    /// such as Linux `p9_write_work` (`kworker/*`).
    last_user_proc: Option<ProcInfo>,
    /// Process snapshot captured synchronously inside `wasm_driver_vsock_send` (port 564 / 9P).
    last_p9_proc: Option<ProcInfo>,
    /// Process snapshot captured synchronously inside `wasm_driver_net_send`.
    last_net_proc: Option<ProcInfo>,
}

fn is_user_task(info: &ProcInfo) -> bool {
    info.pid > 0 && info.pid != 2 && info.ppid != 2
}

impl VmiTracker {
    pub fn new(memory: SharedMemory, memory_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            memory,
            memory_bytes,
            current_task: AtomicU64::new(0),
            offsets: OnceLock::new(),
            state: Mutex::new(VmiState {
                swapper_addr: None,
                live_tasks: HashSet::new(),
                known_procs: HashMap::new(),
                last_user_proc: None,
                last_p9_proc: None,
                last_net_proc: None,
            }),
        })
    }

    pub fn offsets(&self) -> Option<TaskStructOffsets> {
        self.offsets.get().copied()
    }

    fn mem_read(&self, addr: usize, dst: &mut [u8]) -> bool {
        if addr == 0 || addr.saturating_add(dst.len()) > self.memory_bytes {
            return false;
        }
        let data = self.memory.data();
        if addr.saturating_add(dst.len()) > data.len() {
            return false;
        }
        for (i, b) in dst.iter_mut().enumerate() {
            unsafe {
                *b = AtomicU8::from_ptr(data[addr + i].get()).load(Ordering::Relaxed);
            }
        }
        true
    }

    fn read_u32(&self, addr: usize) -> Option<u32> {
        let mut buf = [0u8; 4];
        if self.mem_read(addr, &mut buf) {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_ptr(&self, addr: usize, ptr_size: usize) -> Option<usize> {
        if ptr_size == 4 {
            self.read_u32(addr).map(|v| v as usize)
        } else {
            let mut buf = [0u8; 8];
            if self.mem_read(addr, &mut buf) {
                Some(u64::from_le_bytes(buf) as usize)
            } else {
                None
            }
        }
    }

    fn read_comm(&self, task_addr: usize, comm_off: usize) -> Option<String> {
        let mut buf = [0u8; 16];
        if !self.mem_read(task_addr.checked_add(comm_off)?, &mut buf) {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        let slice = &buf[..end];
        if !slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        std::str::from_utf8(slice).ok().map(str::to_string)
    }

    /// Read a [`ProcInfo`] directly from a guest `struct task_struct *` address in `SharedMemory`.
    pub fn read_proc(&self, task_addr: usize) -> Option<ProcInfo> {
        let off = *self.offsets.get()?;
        let pid = self.read_u32(task_addr.checked_add(off.pid_off)?)?;
        let tgid = self.read_u32(task_addr.checked_add(off.tgid_off)?)?;
        let comm = self.read_comm(task_addr, off.comm_off)?;
        let parent_ptr = self.read_ptr(task_addr.checked_add(off.parent_off)?, off.ptr_size)?;
        let ppid = if parent_ptr != 0 && parent_ptr != task_addr {
            self.read_u32(parent_ptr.saturating_add(off.pid_off))
                .unwrap_or(0)
        } else {
            0
        };
        Some(ProcInfo {
            pid,
            tgid,
            ppid,
            comm,
        })
    }

    /// Auto-calibrate `struct task_struct` offsets directly from live boot tasks in `SharedMemory`.
    /// Safe to call multiple times; locks offsets permanently once verified.
    pub fn calibrate(&self) -> Option<TaskStructOffsets> {
        if let Some(off) = self.offsets.get() {
            return Some(*off);
        }
        let (swapper_hint, tasks): (Option<usize>, Vec<usize>) = {
            let st = self.state.lock().unwrap();
            (st.swapper_addr, st.live_tasks.iter().copied().collect())
        };
        if tasks.len() < 3 {
            return None;
        }

        // 1. Locate `comm_off` by finding "swapper/0\0" and verifying "kthreadd\0" at the same offset
        let mut scan_candidates = Vec::new();
        if let Some(sw) = swapper_hint {
            scan_candidates.push(sw);
        }
        for &t in &tasks {
            if Some(t) != swapper_hint {
                scan_candidates.push(t);
            }
        }

        let mut found_comm: Option<(usize, usize, usize)> = None; // (comm_off, swapper_addr, kthreadd_addr)
        let mut buf = vec![0u8; 4096];
        for sw_addr in scan_candidates {
            if !self.mem_read(sw_addr, &mut buf) {
                continue;
            }
            for pos in find_subslice_all(&buf, b"swapper/0\0") {
                for &other in &tasks {
                    if other == sw_addr {
                        continue;
                    }
                    let mut kb = [0u8; 9];
                    if self.mem_read(other + pos, &mut kb) && &kb == b"kthreadd\0" {
                        found_comm = Some((pos, sw_addr, other));
                        break;
                    }
                }
                if found_comm.is_some() {
                    break;
                }
            }
            if found_comm.is_some() {
                break;
            }
        }
        let (comm_off, swapper_addr, kthreadd_addr) = found_comm?;

        // 2. Locate `(pid_off, tgid_off, parent_off, ptr_size)` using structural invariants:
        //    - swapper/0: pid=0, tgid=0
        //    - kthreadd:  pid=2, tgid=2, real_parent == swapper_addr
        //    - kernel children (kworker/*, etc.): real_parent == kthreadd_addr, pid == tgid > 2
        let mut sw_buf = vec![0u8; 4096];
        let mut kt_buf = vec![0u8; 4096];
        if !self.mem_read(swapper_addr, &mut sw_buf) || !self.mem_read(kthreadd_addr, &mut kt_buf) {
            return None;
        }

        let search_limit = (comm_off + 256).min(4096 - 48);
        for pid_off in (0..search_limit).step_by(4) {
            let sw_pid = u32::from_le_bytes(sw_buf[pid_off..pid_off + 4].try_into().unwrap());
            let sw_tgid = u32::from_le_bytes(sw_buf[pid_off + 4..pid_off + 8].try_into().unwrap());
            if sw_pid != 0 || sw_tgid != 0 {
                continue;
            }
            let kt_pid = u32::from_le_bytes(kt_buf[pid_off..pid_off + 4].try_into().unwrap());
            let kt_tgid = u32::from_le_bytes(kt_buf[pid_off + 4..pid_off + 8].try_into().unwrap());
            if kt_pid != 2 || kt_tgid != 2 {
                continue;
            }

            // Look for `real_parent` pointer right after `tgid` (within +8..+64 bytes)
            for ptr_size in [4usize, 8usize] {
                let mut parent_off = pid_off + 8;
                // Align to ptr_size
                parent_off = (parent_off + ptr_size - 1) & !(ptr_size - 1);
                let max_parent = (pid_off + 64).min(4096 - ptr_size);
                while parent_off <= max_parent {
                    let kt_parent = if ptr_size == 4 {
                        u32::from_le_bytes(kt_buf[parent_off..parent_off + 4].try_into().unwrap())
                            as usize
                    } else {
                        u64::from_le_bytes(kt_buf[parent_off..parent_off + 8].try_into().unwrap())
                            as usize
                    };
                    if kt_parent == swapper_addr {
                        // Confirm at least 2 other tasks have real_parent == kthreadd_addr with sane PIDs
                        let mut matched_children = 0usize;
                        for &t in &tasks {
                            if t == swapper_addr || t == kthreadd_addr {
                                continue;
                            }
                            if let (Some(p), Some(tg), Some(par)) = (
                                self.read_u32(t + pid_off),
                                self.read_u32(t + pid_off + 4),
                                self.read_ptr(t + parent_off, ptr_size),
                            ) && par == kthreadd_addr
                                && p > 2
                                && p < 65_536
                                && tg == p
                            {
                                matched_children += 1;
                            }
                        }
                        if matched_children >= 2 {
                            let off = TaskStructOffsets {
                                comm_off,
                                pid_off,
                                tgid_off: pid_off + 4,
                                parent_off,
                                ptr_size,
                            };
                            let _ = self.offsets.set(off);
                            // Seed known_procs with currently live tasks so boot-time kernel threads don't spam execs
                            let mut st = self.state.lock().unwrap();
                            for &t in &tasks {
                                if let Some(info) = self.read_proc(t) {
                                    st.known_procs.insert(t, (info.pid, info.comm));
                                }
                            }
                            return Some(off);
                        }
                    }
                    parent_off += ptr_size;
                }
            }
        }
        None
    }

    /// Record a task switch on the boot CPU.
    pub fn on_switch(&self, prev: i64, next: i64, prev_dead: i32, monitor: &Monitor) {
        self.on_cpu_switch(0, prev, next, prev_dead, monitor)
    }

    pub(crate) fn on_cpu_switch(
        &self,
        cpu: usize,
        prev: i64,
        next: i64,
        prev_dead: i32,
        monitor: &Monitor,
    ) {
        let prev_addr = prev as u64 as usize;
        let next_addr = next as u64 as usize;
        // The SMP kernel dispatches host device requests on CPU 0. A switch
        // on another CPU must not change the process sampled by those hooks.
        if cpu == 0 {
            self.current_task.store(next as u64, Ordering::Release);
        }

        let mut events_to_emit: Vec<AuditEvent> = Vec::new();
        let calibrated = self.offsets.get().is_some();

        {
            let mut st = self.state.lock().unwrap();
            if cpu == 0 && st.swapper_addr.is_none() && prev_addr != 0 {
                st.swapper_addr = Some(prev_addr);
            }
            if prev_dead != 0 {
                st.live_tasks.remove(&prev_addr);
                let live_info = if calibrated && prev_addr != 0 {
                    self.read_proc(prev_addr)
                } else {
                    None
                };
                let prev_known = st.known_procs.remove(&prev_addr);
                if calibrated && monitor.is_active() {
                    if let Some(info) = live_info
                        && info.pid > 0
                    {
                        let changed = match &prev_known {
                            Some((old_pid, old_comm)) => {
                                *old_pid != info.pid || *old_comm != info.comm
                            }
                            None => true,
                        };
                        if changed {
                            events_to_emit.push(AuditEvent::ProcExec {
                                ts_ms: now_unix_ms(),
                                pid: info.pid,
                                ppid: info.ppid,
                                comm: info.comm.clone(),
                            });
                        }
                        events_to_emit.push(AuditEvent::ProcExit {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            comm: info.comm,
                        });
                    } else if let Some((pid, comm)) = prev_known
                        && pid > 0
                    {
                        events_to_emit.push(AuditEvent::ProcExit {
                            ts_ms: now_unix_ms(),
                            pid,
                            comm,
                        });
                    }
                }
            } else if prev_addr != 0 {
                st.live_tasks.insert(prev_addr);
            }
            if next_addr != 0 {
                st.live_tasks.insert(next_addr);
            }

            if calibrated {
                let emit_active = monitor.is_active();
                for &addr in &[prev_addr, next_addr] {
                    if addr == 0 || (addr == prev_addr && prev_dead != 0) {
                        continue;
                    }
                    if let Some(info) = self.read_proc(addr)
                        && info.pid > 0
                    {
                        if cpu == 0 && is_user_task(&info) {
                            st.last_user_proc = Some(info.clone());
                        }
                        if emit_active {
                            let changed = match st.known_procs.get(&addr) {
                                Some((old_pid, old_comm)) => {
                                    *old_pid != info.pid || *old_comm != info.comm
                                }
                                None => true,
                            };
                            if changed {
                                st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                                events_to_emit.push(AuditEvent::ProcExec {
                                    ts_ms: now_unix_ms(),
                                    pid: info.pid,
                                    ppid: info.ppid,
                                    comm: info.comm,
                                });
                            }
                        }
                    }
                }
            }
        }

        for ev in events_to_emit {
            monitor.emit(ev);
        }
    }

    /// Hook called on `wasm_stack_drop(task)`.
    pub fn on_stack_drop(&self, task: i64, monitor: &Monitor) {
        let addr = task as u64 as usize;
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.live_tasks.remove(&addr);
            st.known_procs.remove(&addr)
        };
        if let Some((pid, comm)) = removed
            && self.offsets.get().is_some()
            && pid > 0
            && monitor.is_active()
        {
            monitor.emit(AuditEvent::ProcExit {
                ts_ms: now_unix_ms(),
                pid,
                comm,
            });
        }
    }

    /// Read the currently executing guest process on CPU 0 (if calibrated).
    pub fn current_proc(&self) -> Option<ProcInfo> {
        let addr = self.current_task.load(Ordering::Acquire) as usize;
        if addr == 0 {
            return None;
        }
        self.read_proc(addr)
    }

    /// Record the guest process currently sending a 9P (vsock port 564) request.
    /// Linux `net/9p/trans_fd` dispatches TX via `p9_write_work` on `kworker/*`, so when `current`
    /// is a kernel thread (`ppid == 2`), attribute the request to the userspace task that just
    /// yielded into it.
    pub fn record_p9_tx(&self, monitor: &Monitor) {
        if let Some(info) = self.current_proc() {
            let mut emit_exec = None;
            {
                let mut st = self.state.lock().unwrap();
                if info.pid > 0 {
                    let addr = self.current_task.load(Ordering::Acquire) as usize;
                    let changed = match st.known_procs.get(&addr) {
                        Some((p, c)) => *p != info.pid || *c != info.comm,
                        None => true,
                    };
                    if changed && monitor.is_active() {
                        st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                        emit_exec = Some(AuditEvent::ProcExec {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            ppid: info.ppid,
                            comm: info.comm.clone(),
                        });
                    }
                }
                if is_user_task(&info) {
                    st.last_user_proc = Some(info.clone());
                    st.last_p9_proc = Some(info);
                } else if let Some(user_proc) = st.last_user_proc.clone() {
                    st.last_p9_proc = Some(user_proc);
                } else if info.pid > 0 {
                    st.last_p9_proc = Some(info);
                }
            }
            if let Some(ev) = emit_exec {
                monitor.emit(ev);
            }
        }
    }

    /// Record the guest process currently sending a network frame.
    pub fn record_net_tx(&self, monitor: &Monitor) {
        if let Some(info) = self.current_proc() {
            let mut emit_exec = None;
            {
                let mut st = self.state.lock().unwrap();
                if info.pid > 0 {
                    let addr = self.current_task.load(Ordering::Acquire) as usize;
                    let changed = match st.known_procs.get(&addr) {
                        Some((p, c)) => *p != info.pid || *c != info.comm,
                        None => true,
                    };
                    if changed && monitor.is_active() {
                        st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                        emit_exec = Some(AuditEvent::ProcExec {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            ppid: info.ppid,
                            comm: info.comm.clone(),
                        });
                    }
                }
                if is_user_task(&info) {
                    st.last_user_proc = Some(info.clone());
                    st.last_net_proc = Some(info);
                } else if let Some(user_proc) = st.last_user_proc.clone() {
                    st.last_net_proc = Some(user_proc);
                } else if st.last_net_proc.is_none() && info.pid > 0 {
                    st.last_net_proc = Some(info);
                }
            }
            if let Some(ev) = emit_exec {
                monitor.emit(ev);
            }
        }
    }

    /// Best-effort process attribution for an active 9P filesystem request.
    pub fn last_p9_proc(&self) -> Option<ProcInfo> {
        let st = self.state.lock().unwrap();
        st.last_p9_proc
            .clone()
            .or_else(|| st.last_user_proc.clone())
            .or_else(|| self.current_proc())
    }

    /// Best-effort process attribution for an active network request.
    pub fn last_net_proc(&self) -> Option<ProcInfo> {
        let st = self.state.lock().unwrap();
        st.last_net_proc
            .clone()
            .or_else(|| st.last_user_proc.clone())
            .or_else(|| self.current_proc())
    }

    /// Snapshot all currently live guest processes directly from `SharedMemory` (sorted by PID).
    /// Works instantaneously even while the guest VM is completely frozen via [`crate::Vm::pause`].
    pub fn active_processes(&self) -> Vec<ProcInfo> {
        if self.offsets.get().is_none() {
            return Vec::new();
        }
        let addrs: Vec<usize> = self
            .state
            .lock()
            .unwrap()
            .live_tasks
            .iter()
            .copied()
            .collect();
        let mut procs: Vec<ProcInfo> = addrs
            .into_iter()
            .filter_map(|addr| self.read_proc(addr))
            .collect();
        procs.sort_by_key(|p| (p.pid, p.tgid));
        procs.dedup_by_key(|p| p.pid);
        procs
    }
}

fn find_subslice_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..=haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_subslice_all_finds_multiple_matches() {
        assert_eq!(
            find_subslice_all(b"xxswapper/0\0yy", b"swapper/0\0"),
            vec![2]
        );
        assert_eq!(find_subslice_all(b"abcabc", b"abc"), vec![0, 3]);
        assert!(find_subslice_all(b"short", b"muchlonger").is_empty());
    }
}
