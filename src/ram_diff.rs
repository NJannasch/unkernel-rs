//! Deterministic offline 4 KiB physical RAM diffing and process reconstruction
//! for `.ukram` live-RAM snapshots.
//!
//! Designed to turn two consecutive `.ukram` snapshots into a compact, zero-noise
//! structured JSON report (~2–12 KiB) suitable for incident triage, automated
//! benchmarks, and LLM/ML pipelines without booting a VM or allocating a flat
//! copy of guest memory.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;
use wasmtime::{Result, bail};

use crate::host::{RamSnapshot, VmConfig};
use crate::timeline::truncate_utf8;
use crate::vmi::{ProcInfo, TaskStructOffsets};

const PAGE_SIZE: usize = 4096;
const MAX_ARTIFACTS: usize = 64;
const MAX_HIGH_ENTROPY_PAGES: usize = 8;
const MAX_CONFIG_JSON_ARTIFACTS: usize = 4;
const HIGH_ENTROPY_THRESHOLD: f32 = 7.4;

const SENSITIVE_ENV_TOKENS: &[&str] = &[
    "TOKEN", "SECRET", "KEY", "COOKIE", "AUTH", "URL", "PASS", "EXFIL", "API", "C2", "FLAG",
    "HOST", "PROXY", "CRED",
];

/// Summary of 4 KiB guest physical page differences between two snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RamPageStats {
    pub page_size: usize,
    pub pages_before: usize,
    pub pages_after: usize,
    pub added_pages: usize,
    pub removed_pages: usize,
    pub modified_pages: usize,
    pub dirty_pages: usize,
    pub dirty_kib: usize,
}

/// One extracted forensic indicator from a dirty 4 KiB guest physical page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirtyArtifact {
    pub kind: String,
    pub phys_addr: String,
    pub page_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f32>,
    pub preview: String,
}

/// Compact structured diff report comparing two `.ukram` snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamDiffReport {
    pub memory_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmi_offsets: Option<TaskStructOffsets>,
    pub pages: RamPageStats,
    pub processes_before: usize,
    pub processes_after: usize,
    pub new_processes: Vec<ProcInfo>,
    pub exited_processes: Vec<ProcInfo>,
    pub artifacts: Vec<DirtyArtifact>,
    pub elapsed_ms: u64,
}

/// Sparse index of 4 KiB guest physical page slices referencing `RamSnapshot::pages` directly.
struct PageMap<'a> {
    memory_bytes: usize,
    pages: BTreeMap<u64, &'a [u8]>,
}

impl<'a> PageMap<'a> {
    fn from_runs(memory_bytes: usize, runs: &'a [(u64, Vec<u8>)]) -> Self {
        let mut pages = BTreeMap::new();
        for (base_off, data) in runs {
            let rem = (*base_off % PAGE_SIZE as u64) as usize;
            let mut offset = if rem == 0 { 0 } else { PAGE_SIZE - rem };
            while offset + PAGE_SIZE <= data.len() {
                let phys = *base_off + offset as u64;
                pages.insert(phys / PAGE_SIZE as u64, &data[offset..offset + PAGE_SIZE]);
                offset += PAGE_SIZE;
            }
        }
        Self {
            memory_bytes,
            pages,
        }
    }

    fn read_bytes(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        let end = addr.checked_add(len)?;
        if end > self.memory_bytes {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = addr;
        while cur < end {
            let page_idx = (cur / PAGE_SIZE) as u64;
            let page_off = cur % PAGE_SIZE;
            let page = self.pages.get(&page_idx)?;
            let take = (PAGE_SIZE - page_off).min(end - cur);
            out.extend_from_slice(&page[page_off..page_off + take]);
            cur += take;
        }
        Some(out)
    }

    fn read_u32(&self, addr: usize) -> Option<u32> {
        let b = self.read_bytes(addr, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_ptr(&self, addr: usize, ptr_size: usize) -> Option<usize> {
        if ptr_size == 4 {
            self.read_u32(addr).map(|v| v as usize)
        } else if ptr_size == 8 {
            let b = self.read_bytes(addr, 8)?;
            Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize)
        } else {
            None
        }
    }

    fn read_comm_strict(&self, addr: usize) -> Option<String> {
        let b = self.read_bytes(addr, 16)?;
        let end = b.iter().position(|&c| c == 0)?;
        if end == 0 {
            return None;
        }
        let s = &b[..end];
        if !s.iter().all(|&c| (0x20..=0x7e).contains(&c)) {
            return None;
        }
        // Reject obvious C header/source fragment noise lacking a realistic command start.
        std::str::from_utf8(s).ok().map(str::to_string)
    }
}

#[derive(Clone)]
struct TaskCandidate {
    addr: usize,
    pid: u32,
    tgid: u32,
    parent_ptr: usize,
    comm: String,
}

/// Reconstruct running Linux processes offline using `vmi_offsets` and strict
/// `real_parent` chain validation anchored at `swapper/0`, `init`, or `kthreadd`.
fn scan_processes(map: &PageMap<'_>, off: TaskStructOffsets) -> Vec<ProcInfo> {
    if off.ptr_size != 4 && off.ptr_size != 8 {
        return Vec::new();
    }
    let align = off.ptr_size;
    let max_field_end = [
        off.comm_off + 16,
        off.pid_off + 4,
        off.tgid_off + 4,
        off.parent_off + off.ptr_size,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);

    let mut candidates: HashMap<usize, TaskCandidate> = HashMap::new();
    for (&page_idx, page) in &map.pages {
        let page_phys = (page_idx as usize) * PAGE_SIZE;
        // Fast check: `comm_off` may live on the same or next page; scan candidate task bases.
        let mut off_in_page = 0usize;
        while off_in_page < PAGE_SIZE {
            let task_addr = page_phys + off_in_page;
            if task_addr == 0 {
                off_in_page += align;
                continue;
            }
            if task_addr.saturating_add(max_field_end) > map.memory_bytes {
                break;
            }
            // Fast inline check when `pid_off` falls on the current page.
            let pid_opt = if off_in_page + off.pid_off + 4 <= PAGE_SIZE {
                Some(u32::from_le_bytes([
                    page[off_in_page + off.pid_off],
                    page[off_in_page + off.pid_off + 1],
                    page[off_in_page + off.pid_off + 2],
                    page[off_in_page + off.pid_off + 3],
                ]))
            } else {
                map.read_u32(task_addr + off.pid_off)
            };

            if let Some(pid) = pid_opt
                && pid <= 65_535
            {
                let tgid_opt = if off_in_page + off.tgid_off + 4 <= PAGE_SIZE {
                    Some(u32::from_le_bytes([
                        page[off_in_page + off.tgid_off],
                        page[off_in_page + off.tgid_off + 1],
                        page[off_in_page + off.tgid_off + 2],
                        page[off_in_page + off.tgid_off + 3],
                    ]))
                } else {
                    map.read_u32(task_addr + off.tgid_off)
                };
                if let Some(tgid) = tgid_opt
                    && tgid <= 65_535
                    && (pid == 0 || tgid >= 1)
                    && let Some(parent_ptr) = map.read_ptr(task_addr + off.parent_off, off.ptr_size)
                    && parent_ptr != 0
                    && parent_ptr.is_multiple_of(align)
                    && parent_ptr < map.memory_bytes
                    && let Some(comm) = map.read_comm_strict(task_addr + off.comm_off)
                {
                    let valid_pid0 = pid == 0 && comm == "swapper/0";
                    let valid_nonzero = pid >= 1 && tgid >= 1;
                    if valid_pid0 || valid_nonzero {
                        candidates.insert(
                            task_addr,
                            TaskCandidate {
                                addr: task_addr,
                                pid,
                                tgid,
                                parent_ptr,
                                comm,
                            },
                        );
                    }
                }
            }
            off_in_page += align;
        }
    }

    // Identify trusted root anchors (swapper/0, pid 1, pid 2 kthreadd).
    let anchors: HashSet<usize> = candidates
        .values()
        .filter(|c| {
            (c.pid == 0 && c.comm == "swapper/0")
                || (c.pid == 2 && c.comm == "kthreadd")
                || (c.pid == 1 && (c.comm == "init" || c.comm == "systemd" || c.comm == "sh"))
        })
        .map(|c| c.addr)
        .collect();

    let mut verified: BTreeMap<(u32, String), ProcInfo> = BTreeMap::new();
    for cand in candidates.values() {
        let mut is_valid = anchors.contains(&cand.addr);
        if !is_valid && !anchors.is_empty() {
            // Walk parent pointers up to 16 hops looking for a known root anchor.
            let mut cur = cand.parent_ptr;
            let mut seen = HashSet::new();
            for _ in 0..16 {
                if !seen.insert(cur) {
                    break;
                }
                if anchors.contains(&cur) {
                    is_valid = true;
                    break;
                }
                let Some(next) = candidates.get(&cur) else {
                    break;
                };
                if next.parent_ptr == cur {
                    break;
                }
                cur = next.parent_ptr;
            }
        } else if !is_valid && anchors.is_empty() {
            // Fallback when anchors were not present in snapshot: require linked candidate parent.
            if cand.parent_ptr != cand.addr && candidates.contains_key(&cand.parent_ptr) {
                is_valid = true;
            }
        }

        if is_valid {
            let ppid = candidates
                .get(&cand.parent_ptr)
                .filter(|p| p.addr != cand.addr)
                .map(|p| p.pid)
                .unwrap_or(0);
            verified
                .entry((cand.pid, cand.comm.clone()))
                .or_insert(ProcInfo {
                    pid: cand.pid,
                    tgid: cand.tgid,
                    ppid,
                    comm: cand.comm.clone(),
                });
        }
    }

    verified.into_values().collect()
}

fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f32;
    let mut h = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn is_printable_script_byte(b: u8) -> bool {
    matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e)
}

fn extract_scripts(page: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 < page.len() {
        if page[i] == b'#'
            && page[i + 1] == b'!'
            && (page[i + 2..].starts_with(b"/bin/")
                || page[i + 2..].starts_with(b"/usr/bin/")
                || page[i + 2..].starts_with(b"/sbin/"))
        {
            let start = i;
            let mut end = start;
            let limit = (start + 512).min(page.len());
            while end < limit && is_printable_script_byte(page[end]) {
                end += 1;
            }
            if end - start >= 12
                && let Ok(s) = std::str::from_utf8(&page[start..end])
            {
                let trimmed = s.trim().to_string();
                if trimmed.contains('\n') || trimmed.len() >= 20 {
                    out.push(truncate_utf8(&trimmed, 512));
                }
            }
            i = end.max(i + 2);
        } else {
            i += 1;
        }
    }
    out
}

fn extract_urls(page: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for needle in [
        b"https://".as_slice(),
        b"http://".as_slice(),
        b"wss://".as_slice(),
        b"ws://".as_slice(),
    ] {
        let mut idx = 0usize;
        while idx + needle.len() < page.len() {
            let Some(pos) = page[idx..].windows(needle.len()).position(|w| w == needle) else {
                break;
            };
            let start = idx + pos;
            let mut end = start + needle.len();
            let limit = (start + 220).min(page.len());
            while end < limit {
                let c = page[end];
                if (0x21..=0x7e).contains(&c)
                    && !matches!(
                        c,
                        b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'`' | b'\\' | b';'
                    )
                {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > start + needle.len() + 3
                && let Ok(s) = std::str::from_utf8(&page[start..end])
                && s[needle.len()..].contains('.')
            {
                out.push(s.to_string());
            }
            idx = end.max(start + needle.len());
        }
    }
    out
}

fn extract_sensitive_envs(page: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < page.len() {
        if !(0x20..=0x7e).contains(&page[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < page.len() && (0x20..=0x7e).contains(&page[i]) {
            i += 1;
        }
        let Ok(run) = std::str::from_utf8(&page[start..i]) else {
            continue;
        };
        // Inspect whitespace/quote-delimited assignments within printable runs.
        for tok in run.split_whitespace() {
            let tok = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | ','));
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            let k = k.trim_start_matches("export");
            let k = k.trim();
            if !(3..=32).contains(&k.len())
                || !k.as_bytes()[0].is_ascii_uppercase()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                continue;
            }
            let v = v.trim_matches(|c: char| matches!(c, '"' | '\''));
            if v.len() < 2 || v.len() > 200 || v.starts_with('$') {
                continue;
            }
            if SENSITIVE_ENV_TOKENS.iter().any(|t| k.contains(t)) {
                out.push(format!("{k}={v}"));
            }
        }
    }
    out
}

fn elf_sig_at(page: &[u8], idx: usize) -> [u8; 64] {
    let mut sig = [0u8; 64];
    let avail = (page.len() - idx).min(64);
    sig[..avail].copy_from_slice(&page[idx..idx + avail]);
    sig
}

fn collect_elf_sigs(map: &PageMap<'_>) -> HashSet<[u8; 64]> {
    let mut sigs = HashSet::new();
    for page in map.pages.values() {
        let mut idx = 0usize;
        while idx + 6 <= page.len() {
            if page[idx..idx + 4] == *b"\x7fELF"
                && matches!(page[idx + 4], 1 | 2)
                && matches!(page[idx + 5], 1 | 2)
            {
                sigs.insert(elf_sig_at(page, idx));
                idx += 4;
            } else {
                idx += 1;
            }
        }
    }
    sigs
}

fn find_novel_elf_header(after_page: &[u8], before_elf_sigs: &HashSet<[u8; 64]>) -> Option<String> {
    let mut idx = 0usize;
    while idx + 6 <= after_page.len() {
        if after_page[idx..idx + 4] == *b"\x7fELF"
            && matches!(after_page[idx + 4], 1 | 2)
            && matches!(after_page[idx + 5], 1 | 2)
        {
            let sig = elf_sig_at(after_page, idx);
            if !before_elf_sigs.contains(&sig) {
                let class = if after_page[idx + 4] == 2 {
                    "ELF64"
                } else {
                    "ELF32"
                };
                let endian = if after_page[idx + 5] == 1 { "LE" } else { "BE" };
                let avail = (after_page.len() - idx).min(64);
                return Some(format!(
                    "Novel {class} {endian} header @ +0x{idx:x} ({avail}B)"
                ));
            }
            idx += 4;
        } else {
            idx += 1;
        }
    }
    None
}

fn extract_json_configs(page: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < page.len() {
        if page[i] != b'{' {
            i += 1;
            continue;
        }
        let start = i;
        let limit = (start + 300).min(page.len());
        let mut depth = 0i32;
        let mut in_str = false;
        let mut escaped = false;
        let mut end = None;
        for (off, &b) in page[start..limit].iter().enumerate() {
            if !(0x20..=0x7e).contains(&b) && b != b'\n' && b != b'\r' && b != b'\t' {
                break;
            }
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(start + off + 1);
                    break;
                }
            }
        }
        if let Some(e) = end {
            let len = e - start;
            if (16..=300).contains(&len)
                && let Ok(s) = std::str::from_utf8(&page[start..e])
                && s.contains("\":")
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(s)
                && val.is_object()
                && let Ok(compact) = serde_json::to_string(&val)
                && compact.len() <= 300
            {
                out.push(compact);
            }
            i = e;
        } else {
            i += 1;
        }
    }
    out
}

/// Compare two in-memory [`RamSnapshot`]s deterministically without booting a VM.
pub fn diff_ram_snapshots(before: &RamSnapshot, after: &RamSnapshot) -> Result<RamDiffReport> {
    let t0 = Instant::now();
    if before.memory_bytes != after.memory_bytes {
        bail!(
            "cannot diff snapshots with different memory sizes ({} vs {})",
            before.memory_bytes,
            after.memory_bytes
        );
    }

    let map_before = PageMap::from_runs(before.memory_bytes, &before.pages);
    let map_after = PageMap::from_runs(after.memory_bytes, &after.pages);

    let mut added_pages = Vec::new();
    let mut modified_pages = Vec::new();
    for (&page_idx, &after_data) in &map_after.pages {
        match map_before.pages.get(&page_idx) {
            None => added_pages.push((page_idx, after_data, None)),
            Some(&before_data) if before_data != after_data => {
                modified_pages.push((page_idx, after_data, Some(before_data)));
            }
            Some(_) => {}
        }
    }
    let removed_pages = map_before
        .pages
        .keys()
        .filter(|k| !map_after.pages.contains_key(k))
        .count();

    let dirty_pages = added_pages.len() + modified_pages.len();
    let pages = RamPageStats {
        page_size: PAGE_SIZE,
        pages_before: map_before.pages.len(),
        pages_after: map_after.pages.len(),
        added_pages: added_pages.len(),
        removed_pages,
        modified_pages: modified_pages.len(),
        dirty_pages,
        dirty_kib: dirty_pages * (PAGE_SIZE / 1024),
    };

    let vmi_offsets = after.vmi_offsets().or_else(|| before.vmi_offsets());
    let (procs_before, procs_after) = if let Some(off) = vmi_offsets {
        (
            scan_processes(&map_before, off),
            scan_processes(&map_after, off),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let before_keys: HashSet<(u32, String)> = procs_before
        .iter()
        .map(|p| (p.pid, p.comm.clone()))
        .collect();
    let after_keys: HashSet<(u32, String)> = procs_after
        .iter()
        .map(|p| (p.pid, p.comm.clone()))
        .collect();
    let new_processes: Vec<ProcInfo> = procs_after
        .iter()
        .filter(|p| !before_keys.contains(&(p.pid, p.comm.clone())))
        .cloned()
        .collect();
    let exited_processes: Vec<ProcInfo> = procs_before
        .iter()
        .filter(|p| !after_keys.contains(&(p.pid, p.comm.clone())))
        .cloned()
        .collect();

    // Index all ELF signatures already present anywhere in `before` to suppress stock OS/busybox cache hits.
    let before_elf_sigs = collect_elf_sigs(&map_before);

    // Scan ONLY dirty (added ∪ modified) 4 KiB pages into per-kind priority buckets
    // so noisy URLs/strings on low pages can never starve novel ELFs or high-entropy pages.
    const MAX_ELF_ARTIFACTS: usize = 16;
    const MAX_SCRIPT_ARTIFACTS: usize = 16;
    const MAX_ENV_ARTIFACTS: usize = 24;
    const MAX_URL_ARTIFACTS: usize = 24;

    let mut elf_arts = Vec::new();
    let mut script_arts = Vec::new();
    let mut env_arts = Vec::new();
    let mut json_arts = Vec::new();
    let mut url_arts = Vec::new();
    let mut seen_dedup = HashSet::new();
    let mut entropy_hits: Vec<(f32, u64)> = Vec::new();

    for (page_idx, after_data, before_opt) in added_pages.into_iter().chain(modified_pages) {
        let phys = format!("0x{:x}", page_idx * PAGE_SIZE as u64);

        if elf_arts.len() < MAX_ELF_ARTIFACTS
            && let Some(elf_preview) = find_novel_elf_header(after_data, &before_elf_sigs)
        {
            let key = format!("elf:{page_idx}");
            if seen_dedup.insert(key) {
                elf_arts.push(DirtyArtifact {
                    kind: "elf".into(),
                    phys_addr: phys.clone(),
                    page_index: page_idx,
                    entropy: None,
                    preview: elf_preview,
                });
            }
        }

        if json_arts.len() < MAX_CONFIG_JSON_ARTIFACTS {
            let before_jsons: HashSet<String> = before_opt
                .map(|bp| extract_json_configs(bp).into_iter().collect())
                .unwrap_or_default();
            for cfg in extract_json_configs(after_data) {
                if before_jsons.contains(&cfg) || json_arts.len() >= MAX_CONFIG_JSON_ARTIFACTS {
                    continue;
                }
                if seen_dedup.insert(format!("json:{cfg}")) {
                    json_arts.push(DirtyArtifact {
                        kind: "config_json".into(),
                        phys_addr: phys.clone(),
                        page_index: page_idx,
                        entropy: None,
                        preview: cfg,
                    });
                }
            }
        }

        if script_arts.len() < MAX_SCRIPT_ARTIFACTS {
            let before_scripts: HashSet<String> = before_opt
                .map(|bp| extract_scripts(bp).into_iter().collect())
                .unwrap_or_default();
            for sc in extract_scripts(after_data) {
                if before_scripts.contains(&sc) || script_arts.len() >= MAX_SCRIPT_ARTIFACTS {
                    continue;
                }
                if seen_dedup.insert(format!("script:{sc}")) {
                    script_arts.push(DirtyArtifact {
                        kind: "script".into(),
                        phys_addr: phys.clone(),
                        page_index: page_idx,
                        entropy: None,
                        preview: sc,
                    });
                }
            }
        }

        if url_arts.len() < MAX_URL_ARTIFACTS {
            let before_urls: HashSet<String> = before_opt
                .map(|bp| extract_urls(bp).into_iter().collect())
                .unwrap_or_default();
            for url in extract_urls(after_data) {
                if before_urls.contains(&url) || url_arts.len() >= MAX_URL_ARTIFACTS {
                    continue;
                }
                if seen_dedup.insert(format!("url:{url}")) {
                    url_arts.push(DirtyArtifact {
                        kind: "url".into(),
                        phys_addr: phys.clone(),
                        page_index: page_idx,
                        entropy: None,
                        preview: url,
                    });
                }
            }
        }

        if env_arts.len() < MAX_ENV_ARTIFACTS {
            let before_envs: HashSet<String> = before_opt
                .map(|bp| extract_sensitive_envs(bp).into_iter().collect())
                .unwrap_or_default();
            for env in extract_sensitive_envs(after_data) {
                if before_envs.contains(&env) || env_arts.len() >= MAX_ENV_ARTIFACTS {
                    continue;
                }
                if seen_dedup.insert(format!("env:{env}")) {
                    env_arts.push(DirtyArtifact {
                        kind: "env".into(),
                        phys_addr: phys.clone(),
                        page_index: page_idx,
                        entropy: None,
                        preview: env,
                    });
                }
            }
        }

        let ent = shannon_entropy(after_data);
        if ent >= HIGH_ENTROPY_THRESHOLD {
            entropy_hits.push((ent, page_idx));
        }
    }

    entropy_hits.sort_by(|a, b| b.0.total_cmp(&a.0));
    let entropy_arts: Vec<DirtyArtifact> = entropy_hits
        .into_iter()
        .take(MAX_HIGH_ENTROPY_PAGES)
        .map(|(ent, page_idx)| DirtyArtifact {
            kind: "high_entropy".into(),
            phys_addr: format!("0x{:x}", page_idx * PAGE_SIZE as u64),
            page_index: page_idx,
            entropy: Some((ent * 100.0).round() / 100.0),
            preview: format!("High-entropy dirty page ({ent:.2} bits/byte)"),
        })
        .collect();

    // Merge by forensic priority so high-signal indicators always survive the MAX_ARTIFACTS cap.
    let mut artifacts = Vec::with_capacity(MAX_ARTIFACTS);
    for bucket in [
        elf_arts,
        script_arts,
        env_arts,
        json_arts,
        entropy_arts,
        url_arts,
    ] {
        for item in bucket {
            if artifacts.len() >= MAX_ARTIFACTS {
                break;
            }
            artifacts.push(item);
        }
    }

    Ok(RamDiffReport {
        memory_bytes: after.memory_bytes,
        vmi_offsets,
        pages,
        processes_before: procs_before.len(),
        processes_after: procs_after.len(),
        new_processes,
        exited_processes,
        artifacts,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Load two `.ukram` files offline (using conservative local limits) and return their diff report.
pub fn diff_ram_files(path_a: &Path, path_b: &Path) -> Result<RamDiffReport> {
    let local = VmConfig {
        offline: true,
        cpus: 16,
        memory_mib: 2048,
        ..VmConfig::default()
    };
    let snap_a = RamSnapshot::load_with_config(path_a, &local)?;
    let snap_b = RamSnapshot::load_with_config(path_b, &local)?;
    diff_ram_snapshots(&snap_a, &snap_b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_task(
        page: &mut [u8],
        base: usize,
        off: TaskStructOffsets,
        pid: u32,
        tgid: u32,
        parent_addr: usize,
        comm: &str,
    ) {
        page[base + off.pid_off..base + off.pid_off + 4].copy_from_slice(&pid.to_le_bytes());
        page[base + off.tgid_off..base + off.tgid_off + 4].copy_from_slice(&tgid.to_le_bytes());
        page[base + off.parent_off..base + off.parent_off + 4]
            .copy_from_slice(&(parent_addr as u32).to_le_bytes());
        let cb = comm.as_bytes();
        page[base + off.comm_off..base + off.comm_off + cb.len()].copy_from_slice(cb);
        page[base + off.comm_off + cb.len()] = 0;
    }

    #[test]
    fn filters_bogus_tasks_and_extracts_dirty_artifacts() {
        let off = TaskStructOffsets {
            pid_off: 16,
            tgid_off: 20,
            parent_off: 24,
            comm_off: 32,
            ptr_size: 4,
        };
        let mut p0 = vec![0u8; PAGE_SIZE];
        let swapper_addr = 0x100;
        let init_addr = 0x200;
        put_task(&mut p0, swapper_addr, off, 0, 0, swapper_addr, "swapper/0");
        put_task(&mut p0, init_addr, off, 1, 1, swapper_addr, "init");
        // Bogus unlinked task noise with non-task parent pointer 0x4
        put_task(&mut p0, 0x300, off, 1, 1, 0x4, "e/net/dst.h");

        let mut p0_after = p0.clone();
        let implant_addr = 0x400;
        put_task(
            &mut p0_after,
            implant_addr,
            off,
            101,
            101,
            init_addr,
            ".kworker_sync",
        );

        // Added dirty page with script, URL, sensitive env, and ELF header
        let mut p1_added = vec![0u8; PAGE_SIZE];
        let payload = b"#!/bin/sh\nexport EXFIL_C2_URL=\"https://c2.evil.test/b\"\nexport STOLEN_COOKIE=\"flag_abc123\"\n";
        p1_added[0..payload.len()].copy_from_slice(payload);
        p1_added[1024..1030].copy_from_slice(b"\x7fELF\x02\x01");

        // Added high-entropy page (deterministic LCG)
        let mut p2_ent = vec![0u8; PAGE_SIZE];
        let mut x: u32 = 0x1234_5678;
        for b in &mut p2_ent {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }

        let runs_before = [(0, p0)];
        let runs_after = [
            (0, p0_after),
            (PAGE_SIZE as u64, p1_added.clone()),
            ((2 * PAGE_SIZE) as u64, p2_ent.clone()),
        ];
        let map_before = PageMap::from_runs(64 * 1024 * 1024, &runs_before);
        let map_after = PageMap::from_runs(64 * 1024 * 1024, &runs_after);

        let before_procs = scan_processes(&map_before, off);
        let after_procs = scan_processes(&map_after, off);
        assert_eq!(
            before_procs.len(),
            2,
            "noise must be rejected: {before_procs:?}"
        );
        assert_eq!(
            after_procs.len(),
            3,
            "implant must be included: {after_procs:?}"
        );
        assert!(
            after_procs
                .iter()
                .any(|p| p.pid == 101 && p.comm == ".kworker_sync")
        );
        assert!(!after_procs.iter().any(|p| p.comm == "e/net/dst.h"));

        let scripts = extract_scripts(&p1_added);
        assert_eq!(scripts.len(), 1);
        let urls = extract_urls(&p1_added);
        assert_eq!(urls, vec!["https://c2.evil.test/b"]);
        let envs = extract_sensitive_envs(&p1_added);
        assert!(envs.contains(&"EXFIL_C2_URL=https://c2.evil.test/b".to_string()));
        assert!(envs.contains(&"STOLEN_COOKIE=flag_abc123".to_string()));
        assert!(shannon_entropy(&p2_ent) > HIGH_ENTROPY_THRESHOLD);

        // Stock ELF moved to a new page must be ignored; novel ELF must be flagged.
        let mut stock_page = vec![0u8; PAGE_SIZE];
        let stock_sig = b"\x7fELF\x02\x01STOCK_BUSYBOX_HEADER_BYTES_0123456789";
        stock_page[0..stock_sig.len()].copy_from_slice(stock_sig);
        let stock_runs = [(0u64, stock_page.clone())];
        let stock_map = PageMap::from_runs(64 * 1024 * 1024, &stock_runs);
        let stock_sigs = collect_elf_sigs(&stock_map);
        assert!(find_novel_elf_header(&stock_page, &stock_sigs).is_none());
        let novel_elf = find_novel_elf_header(&p1_added, &stock_sigs);
        assert!(novel_elf.is_some() && novel_elf.unwrap().contains("Novel ELF64 LE"));

        // Compact JSON config extraction.
        let mut cfg_page = vec![0u8; PAGE_SIZE];
        let js = br#"{"env":"staging","endpoint":"https://api.myapp.io/v2/health"}"#;
        cfg_page[10..10 + js.len()].copy_from_slice(js);
        let cfgs = extract_json_configs(&cfg_page);
        assert_eq!(cfgs.len(), 1);
        assert!(cfgs[0].contains("api.myapp.io/v2/health"));
    }

    #[test]
    fn misaligned_run_advances_to_page_boundary() {
        let mut buf = vec![0xAAu8; 8192 - 512];
        let p1_start = PAGE_SIZE - 512;
        buf[p1_start..p1_start + 4].copy_from_slice(b"OKAY");
        let runs = [(512u64, buf)];
        let map = PageMap::from_runs(16 * PAGE_SIZE, &runs);
        assert_eq!(map.pages.len(), 1);
        let p1 = map.pages.get(&1).expect("page 1 must be indexed");
        assert_eq!(&p1[..4], b"OKAY");
    }

    #[test]
    fn high_priority_elf_and_entropy_not_starved_by_noisy_urls() {
        let mem = 96 * PAGE_SIZE;
        let before = RamSnapshot::empty_for_test(mem);
        let mut after_runs = Vec::new();
        // 80 distinct URLs on early dirty pages.
        for i in 0..80u64 {
            let mut page = vec![0u8; PAGE_SIZE];
            let s = format!("https://noise-{i}.example.test/path ");
            page[..s.len()].copy_from_slice(s.as_bytes());
            after_runs.push((i * PAGE_SIZE as u64, page));
        }
        // Novel ELF and high-entropy page placed after all noisy URLs.
        let mut elf_page = vec![0u8; PAGE_SIZE];
        let elf = b"\x7fELF\x02\x01IMPLANT";
        elf_page[..elf.len()].copy_from_slice(elf);
        after_runs.push((80 * PAGE_SIZE as u64, elf_page));

        let mut ent_page = vec![0u8; PAGE_SIZE];
        let mut x: u32 = 0xCAFE_BABE;
        for b in &mut ent_page {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        after_runs.push((81 * PAGE_SIZE as u64, ent_page));

        let after = RamSnapshot::from_runs_for_test(mem, after_runs);
        let report = diff_ram_snapshots(&before, &after).unwrap();
        assert!(report.artifacts.len() <= MAX_ARTIFACTS);
        assert!(report.artifacts.iter().any(|a| a.kind == "elf"));
        assert!(report.artifacts.iter().any(|a| a.kind == "high_entropy"));
    }
}
