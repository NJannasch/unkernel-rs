//! Bounded, disk-backed live-RAM timeline recording for forensic time-travel & replay.
//!
//! Each recorded step writes lightweight JSONL metadata (`timeline.jsonl`) and optionally
//! saves a gzip-compressed `.ukram` live-RAM snapshot (`step-NNNN.ukram`). Snapshot objects
//! are dropped immediately after flushing to disk so steady-state host RAM stays flat, and
//! oldest `.ukram` blobs are evicted automatically when either `max_steps` or `max_bytes`
//! is exceeded.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::error::Context as _;
use wasmtime::{Result, bail, format_err};

use crate::host::Vm;

/// Default number of live `.ukram` RAM snapshots kept on disk per timeline.
pub const DEFAULT_MAX_STEPS: usize = 10;
/// Default total disk budget (bytes) for `.ukram` blobs per timeline (64 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default cap on lightweight JSONL metadata entries retained in `timeline.jsonl`.
pub const DEFAULT_MAX_METADATA_ENTRIES: usize = 500;

const TIMELINE_FILE: &str = "timeline.jsonl";
const MAX_PREVIEW_BYTES: usize = 512;
const MAX_WORKSPACE_CHANGES: usize = 64;

/// Retention and storage configuration for [`TimelineRecorder`].
#[derive(Debug, Clone)]
pub struct TimelineConfig {
    pub dir: PathBuf,
    pub max_steps: usize,
    pub max_bytes: u64,
    pub max_metadata_entries: usize,
}

impl TimelineConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_steps: DEFAULT_MAX_STEPS,
            max_bytes: DEFAULT_MAX_BYTES,
            max_metadata_entries: DEFAULT_MAX_METADATA_ENTRIES,
        }
    }
}

/// Input metadata describing a step to record.
#[derive(Debug, Clone, Default)]
pub struct StepMeta {
    pub kind: String,
    pub label: String,
    pub cmd: Option<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub capture_ram: bool,
}

/// One persisted entry in `timeline.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineStep {
    pub step: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_step: Option<u64>,
    pub ts_ms: u64,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub stdout_preview: String,
    #[serde(default)]
    pub stderr_preview: String,
    #[serde(default)]
    pub procs_count: usize,
    #[serde(default)]
    pub workspace_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_file: Option<String>,
    #[serde(default)]
    pub ram_bytes: u64,
    #[serde(default)]
    pub ram_pruned: bool,
}

/// Storage & retention summary for a timeline directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineStats {
    pub steps_count: usize,
    pub ram_blobs: usize,
    pub total_ram_bytes: u64,
    pub max_steps: usize,
    pub max_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_step: Option<u64>,
    pub pruned_blobs: usize,
}

/// Stateful recorder managing `timeline.jsonl` and bounded `.ukram` files.
pub struct TimelineRecorder {
    cfg: TimelineConfig,
    steps: Vec<TimelineStep>,
    next_step: u64,
    current_step: Option<u64>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Truncate `s` to at most `max_bytes` bytes without splitting a UTF-8 code point.
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push('…');
    out
}

fn is_safe_ram_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

#[cfg(unix)]
fn set_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_mode_0600(_path: &Path) {}

fn collect_workspace_changes(vm: &Vm) -> Vec<String> {
    let mut changes = Vec::new();
    for diff in vm.diff_all_workspaces() {
        for p in diff.created {
            changes.push(format!("+ {p}"));
            if changes.len() >= MAX_WORKSPACE_CHANGES {
                return changes;
            }
        }
        for p in diff.modified {
            changes.push(format!("~ {p}"));
            if changes.len() >= MAX_WORKSPACE_CHANGES {
                return changes;
            }
        }
        for p in diff.deleted {
            changes.push(format!("- {p}"));
            if changes.len() >= MAX_WORKSPACE_CHANGES {
                return changes;
            }
        }
    }
    changes
}

impl TimelineRecorder {
    /// Open or initialize a timeline directory, reconciling any missing `.ukram` files.
    pub fn open(cfg: TimelineConfig) -> Result<Self> {
        std::fs::create_dir_all(&cfg.dir)
            .with_context(|| format!("create timeline dir {}", cfg.dir.display()))?;
        let index_path = cfg.dir.join(TIMELINE_FILE);
        let mut steps = Vec::new();
        let mut dirty = false;

        if let Ok(meta) = std::fs::symlink_metadata(&index_path) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to read symlinked timeline index: {}",
                    index_path.display()
                );
            }
            let content = std::fs::read_to_string(&index_path)
                .with_context(|| format!("read timeline index {}", index_path.display()))?;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(mut st) = serde_json::from_str::<TimelineStep>(trimmed) {
                    if let Some(ref fname) = st.ram_file {
                        let valid = is_safe_ram_filename(fname);
                        let p = cfg.dir.join(fname);
                        match if valid {
                            std::fs::symlink_metadata(&p)
                        } else {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "unsafe filename",
                            ))
                        } {
                            Ok(m) if m.file_type().is_file() => {
                                if st.ram_bytes != m.len() {
                                    st.ram_bytes = m.len();
                                    dirty = true;
                                }
                            }
                            _ => {
                                st.ram_file = None;
                                st.ram_bytes = 0;
                                st.ram_pruned = true;
                                dirty = true;
                            }
                        }
                    }
                    steps.push(st);
                }
            }
        }

        let next_step = steps.iter().map(|s| s.step + 1).max().unwrap_or(0);
        let current_step = steps.last().map(|s| s.step);
        let rec = Self {
            cfg,
            steps,
            next_step,
            current_step,
        };
        if dirty {
            rec.persist()?;
        }
        Ok(rec)
    }

    pub fn dir(&self) -> &Path {
        &self.cfg.dir
    }

    pub fn steps(&self) -> &[TimelineStep] {
        &self.steps
    }

    pub fn get_step(&self, step: u64) -> Option<&TimelineStep> {
        self.steps.iter().find(|s| s.step == step)
    }

    pub fn stats(&self) -> TimelineStats {
        let mut ram_blobs = 0usize;
        let mut total_ram_bytes = 0u64;
        let mut pruned_blobs = 0usize;
        for s in &self.steps {
            if s.ram_file.is_some() {
                ram_blobs += 1;
                total_ram_bytes = total_ram_bytes.saturating_add(s.ram_bytes);
            } else if s.ram_pruned {
                pruned_blobs += 1;
            }
        }
        TimelineStats {
            steps_count: self.steps.len(),
            ram_blobs,
            total_ram_bytes,
            max_steps: self.cfg.max_steps,
            max_bytes: self.cfg.max_bytes,
            current_step: self.current_step,
            pruned_blobs,
        }
    }

    /// Capture a step from a live VM. When `meta.capture_ram` is true, takes a gzip-compressed
    /// `.ukram` live-RAM snapshot, writes it atomically to disk, and immediately drops the
    /// in-memory `RamSnapshot` before enforcing retention budgets.
    pub fn record_step(&mut self, vm: &Vm, meta: StepMeta) -> Result<TimelineStep> {
        let step = self.next_step;
        let parent_step = self.current_step;
        let procs_count = vm.active_processes().len();
        let workspace_changes = collect_workspace_changes(vm);

        let (ram_file, ram_bytes, ram_pruned) = if meta.capture_ram && self.cfg.max_steps > 0 {
            let fname = format!("step-{step:04}.ukram");
            let tmp_path = self.cfg.dir.join(format!("{fname}.tmp"));
            let final_path = self.cfg.dir.join(&fname);
            let snap = vm.ram_snapshot()?;
            let save_res = snap.save(&tmp_path);
            drop(snap); // Never retain live RAM snapshots in host memory.
            if let Err(e) = save_res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
            set_mode_0600(&tmp_path);
            std::fs::rename(&tmp_path, &final_path).with_context(|| {
                format!("rename {} -> {}", tmp_path.display(), final_path.display())
            })?;
            let size = std::fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
            (Some(fname), size, false)
        } else {
            (None, 0, false)
        };

        let entry = TimelineStep {
            step,
            parent_step,
            ts_ms: now_ms(),
            kind: meta.kind,
            label: truncate_utf8(&meta.label, 120),
            cmd: meta.cmd.map(|c| truncate_utf8(&c, MAX_PREVIEW_BYTES)),
            exit_code: meta.exit_code,
            signal: meta.signal,
            duration_ms: meta.duration_ms,
            stdout_preview: truncate_utf8(&meta.stdout, MAX_PREVIEW_BYTES),
            stderr_preview: truncate_utf8(&meta.stderr, MAX_PREVIEW_BYTES),
            procs_count,
            workspace_changes,
            ram_file,
            ram_bytes,
            ram_pruned,
        };

        self.steps.push(entry.clone());
        self.current_step = Some(step);
        self.next_step = step + 1;
        self.prune_to_budget()?;
        self.persist()?;
        Ok(self
            .steps
            .iter()
            .rev()
            .find(|s| s.step == step)
            .cloned()
            .unwrap_or(entry))
    }

    /// Append a lightweight auditable rewind entry pointing back to `target_step`.
    pub fn record_rewind(&mut self, target_step: u64, restore_ms: u64) -> Result<TimelineStep> {
        let step = self.next_step;
        let entry = TimelineStep {
            step,
            parent_step: Some(target_step),
            ts_ms: now_ms(),
            kind: "rewind".to_string(),
            label: format!("rewound to #{target_step}"),
            cmd: None,
            exit_code: None,
            signal: None,
            duration_ms: restore_ms,
            stdout_preview: String::new(),
            stderr_preview: String::new(),
            procs_count: 0,
            workspace_changes: Vec::new(),
            ram_file: None,
            ram_bytes: 0,
            ram_pruned: false,
        };
        self.steps.push(entry.clone());
        self.current_step = Some(step);
        self.next_step = step + 1;
        self.prune_to_budget()?;
        self.persist()?;
        Ok(self
            .steps
            .iter()
            .rev()
            .find(|s| s.step == step)
            .cloned()
            .unwrap_or(entry))
    }

    /// Resolve and validate the on-disk `.ukram` path for `step`.
    pub fn ram_snapshot_path(&self, step: u64) -> Result<PathBuf> {
        let st = self
            .get_step(step)
            .ok_or_else(|| format_err!("timeline step #{step} not found"))?;
        let fname = st.ram_file.as_deref().ok_or_else(|| {
            if st.ram_pruned {
                format_err!("RAM snapshot for step #{step} was pruned to stay within budget")
            } else {
                format_err!("step #{step} has no saved RAM snapshot")
            }
        })?;
        if !is_safe_ram_filename(fname) {
            bail!("unsafe RAM snapshot filename for step #{step}");
        }
        let path = self.cfg.dir.join(fname);
        let meta = std::fs::symlink_metadata(&path).map_err(|_| {
            format_err!(
                "RAM snapshot file missing for step #{step}: {}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            bail!("refusing to load symlinked RAM snapshot for step #{step}");
        }
        if !meta.file_type().is_file() {
            bail!(
                "RAM snapshot path is not a regular file for step #{step}: {}",
                path.display()
            );
        }
        Ok(path)
    }

    /// Delete oldest `.ukram` blobs so at most `keep_newest` live blobs remain.
    /// Returns `(deleted_count, freed_bytes)`.
    pub fn prune_all_blobs(&mut self, keep_newest: usize) -> Result<(usize, u64)> {
        let live_indices: Vec<usize> = self
            .steps
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.ram_file.as_ref().map(|_| i))
            .collect();
        let to_drop = live_indices.len().saturating_sub(keep_newest);
        let mut deleted = 0usize;
        let mut freed = 0u64;
        for &idx in live_indices.iter().take(to_drop) {
            let (d, f) = self.evict_blob_at(idx);
            deleted += d;
            freed = freed.saturating_add(f);
        }
        if deleted > 0 {
            self.persist()?;
        }
        Ok((deleted, freed))
    }

    fn evict_blob_at(&mut self, idx: usize) -> (usize, u64) {
        let Some(fname) = self.steps[idx].ram_file.take() else {
            return (0, 0);
        };
        let recorded = self.steps[idx].ram_bytes;
        let mut actual_freed = recorded;
        if is_safe_ram_filename(&fname) {
            let p = self.cfg.dir.join(&fname);
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && !meta.file_type().is_symlink()
            {
                actual_freed = meta.len();
                let _ = std::fs::remove_file(&p);
            }
        }
        self.steps[idx].ram_bytes = 0;
        self.steps[idx].ram_pruned = true;
        (1, actual_freed)
    }

    fn prune_to_budget(&mut self) -> Result<()> {
        // 1. Cap metadata entry count (deleting any attached .ukram for trimmed entries).
        if self.cfg.max_metadata_entries > 0 && self.steps.len() > self.cfg.max_metadata_entries {
            let excess = self.steps.len() - self.cfg.max_metadata_entries;
            for _ in 0..excess {
                let removed = self.steps.remove(0);
                if let Some(fname) = removed.ram_file
                    && is_safe_ram_filename(&fname)
                {
                    let _ = std::fs::remove_file(self.cfg.dir.join(fname));
                }
            }
        }

        // 2. Evict oldest .ukram blobs until both step-count and byte budgets are satisfied.
        loop {
            let live: Vec<(usize, u64)> = self
                .steps
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.ram_file.as_ref().map(|_| (i, s.ram_bytes)))
                .collect();
            let total_bytes: u64 = live.iter().map(|(_, b)| *b).sum();
            let over_count = live.len() > self.cfg.max_steps;
            let over_bytes = total_bytes > self.cfg.max_bytes;
            if (!over_count && !over_bytes) || live.is_empty() {
                break;
            }
            let oldest_idx = live[0].0;
            self.evict_blob_at(oldest_idx);
        }
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        let tmp = self.cfg.dir.join(format!("{TIMELINE_FILE}.tmp"));
        let final_path = self.cfg.dir.join(TIMELINE_FILE);
        {
            let f =
                std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
            let mut w = std::io::BufWriter::new(f);
            for s in &self.steps {
                serde_json::to_writer(&mut w, s)?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
        }
        set_mode_0600(&tmp);
        std::fs::rename(&tmp, &final_path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), final_path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_fake_step(rec: &mut TimelineRecorder, label: &str, blob_bytes: usize) {
        let step = rec.next_step;
        let fname = format!("step-{step:04}.ukram");
        std::fs::write(rec.cfg.dir.join(&fname), vec![b'X'; blob_bytes]).unwrap();
        let entry = TimelineStep {
            step,
            parent_step: rec.current_step,
            ts_ms: now_ms(),
            kind: "exec".into(),
            label: label.into(),
            cmd: Some(label.into()),
            exit_code: Some(0),
            signal: None,
            duration_ms: 1,
            stdout_preview: String::new(),
            stderr_preview: String::new(),
            procs_count: 1,
            workspace_changes: Vec::new(),
            ram_file: Some(fname),
            ram_bytes: blob_bytes as u64,
            ram_pruned: false,
        };
        rec.steps.push(entry);
        rec.current_step = Some(step);
        rec.next_step = step + 1;
        rec.prune_to_budget().unwrap();
        rec.persist().unwrap();
    }

    #[test]
    fn enforces_max_steps_ring_buffer_and_keeps_metadata() {
        let dir = TempDir::new().unwrap();
        let mut cfg = TimelineConfig::new(dir.path());
        cfg.max_steps = 2;
        cfg.max_bytes = 1024 * 1024;
        let mut rec = TimelineRecorder::open(cfg).unwrap();

        for i in 0..4 {
            write_fake_step(&mut rec, &format!("s{i}"), 128);
        }

        let st = rec.stats();
        assert_eq!(st.steps_count, 4);
        assert_eq!(st.ram_blobs, 2);
        assert_eq!(st.pruned_blobs, 2);
        assert!(!dir.path().join("step-0000.ukram").exists());
        assert!(!dir.path().join("step-0001.ukram").exists());
        assert!(dir.path().join("step-0002.ukram").exists());
        assert!(dir.path().join("step-0003.ukram").exists());
        assert!(rec.ram_snapshot_path(0).is_err());
        assert!(rec.ram_snapshot_path(3).is_ok());
    }

    #[test]
    fn enforces_max_bytes_budget() {
        let dir = TempDir::new().unwrap();
        let mut cfg = TimelineConfig::new(dir.path());
        cfg.max_steps = 10;
        cfg.max_bytes = 2500;
        let mut rec = TimelineRecorder::open(cfg).unwrap();

        write_fake_step(&mut rec, "a", 1000);
        write_fake_step(&mut rec, "b", 1000);
        write_fake_step(&mut rec, "c", 1000);

        let st = rec.stats();
        assert_eq!(st.ram_blobs, 2);
        assert_eq!(st.total_ram_bytes, 2000);
        assert!(rec.steps()[0].ram_pruned);
        assert!(rec.steps()[1].ram_file.is_some());
        assert!(rec.steps()[2].ram_file.is_some());
    }

    #[test]
    fn reload_reconciles_externally_deleted_blobs() {
        let dir = TempDir::new().unwrap();
        let cfg = TimelineConfig::new(dir.path());
        let mut rec = TimelineRecorder::open(cfg.clone()).unwrap();
        write_fake_step(&mut rec, "keep", 256);
        write_fake_step(&mut rec, "gone", 256);
        drop(rec);

        std::fs::remove_file(dir.path().join("step-0001.ukram")).unwrap();
        let reloaded = TimelineRecorder::open(cfg).unwrap();
        assert_eq!(reloaded.stats().ram_blobs, 1);
        assert_eq!(reloaded.stats().pruned_blobs, 1);
        assert!(reloaded.get_step(1).unwrap().ram_pruned);
        assert!(reloaded.get_step(1).unwrap().ram_file.is_none());
    }

    #[test]
    fn prune_all_blobs_frees_disk_accurately() {
        let dir = TempDir::new().unwrap();
        let cfg = TimelineConfig::new(dir.path());
        let mut rec = TimelineRecorder::open(cfg).unwrap();
        write_fake_step(&mut rec, "x", 512);
        write_fake_step(&mut rec, "y", 512);
        write_fake_step(&mut rec, "z", 512);

        let (deleted, freed) = rec.prune_all_blobs(1).unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(freed, 1024);
        assert_eq!(rec.stats().ram_blobs, 1);
        assert!(dir.path().join("step-0002.ukram").exists());
    }

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        let s = "hello 🌍 world";
        let t = truncate_utf8(s, 8); // cuts inside the 4-byte emoji
        assert!(t.ends_with('…'));
        assert!(t.starts_with("hello "));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_ram_blob_and_index() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let secret_file = outside.path().join("outside.ukram");
        std::fs::write(&secret_file, b"SECRET_DATA").unwrap();

        let cfg = TimelineConfig::new(dir.path());
        let mut rec = TimelineRecorder::open(cfg.clone()).unwrap();
        write_fake_step(&mut rec, "ok", 128);
        drop(rec);

        // Replace step-0000.ukram with a symlink pointing outside the timeline dir.
        let blob_path = dir.path().join("step-0000.ukram");
        std::fs::remove_file(&blob_path).unwrap();
        symlink(&secret_file, &blob_path).unwrap();

        let reloaded = TimelineRecorder::open(cfg.clone()).unwrap();
        assert!(reloaded.get_step(0).unwrap().ram_pruned);
        assert!(reloaded.get_step(0).unwrap().ram_file.is_none());
        assert!(reloaded.ram_snapshot_path(0).is_err());
        assert!(
            secret_file.exists(),
            "eviction must never delete symlink target"
        );

        // Symlinked timeline.jsonl must be refused on open.
        let idx_dir = TempDir::new().unwrap();
        let idx_target = outside.path().join("fake.jsonl");
        std::fs::write(&idx_target, b"").unwrap();
        symlink(&idx_target, idx_dir.path().join(TIMELINE_FILE)).unwrap();
        assert!(TimelineRecorder::open(TimelineConfig::new(idx_dir.path())).is_err());
    }

    #[test]
    fn post_prune_step_state_matches_tiny_budget() {
        let dir = TempDir::new().unwrap();
        let mut cfg = TimelineConfig::new(dir.path());
        cfg.max_steps = 4;
        cfg.max_bytes = 64; // smaller than a single 256-byte blob
        let mut rec = TimelineRecorder::open(cfg).unwrap();

        write_fake_step(&mut rec, "too-big", 256);
        let post = rec.steps().iter().rev().find(|s| s.step == 0).unwrap();
        assert!(post.ram_file.is_none());
        assert_eq!(post.ram_bytes, 0);
        assert!(post.ram_pruned);
        assert!(!dir.path().join("step-0000.ukram").exists());
    }
}
