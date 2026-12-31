//! UniFFI bindings for `unkernel-rs` targeting Kotlin (Android / JVM) and Swift (macOS / iOS).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use unkernel_rs::{
    ApprovalDecision, ApprovalRequest, AuditEvent, DEFAULT_UNKERNEL_VERSION, ExecOptions,
    MonitorConfig, MountSpec, NetConfig, PortForward, RamSnapshot as RsRamSnapshot, RestoreOptions,
    Vm as RsVm, VmConfig, default_cache_dir as rs_default_cache_dir,
};

uniffi::setup_scaffolding!();

/// Errors returned across the UniFFI boundary to Kotlin and Swift callers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum UnkernelError {
    #[error("configuration error: {detail}")]
    Config { detail: String },
    #[error("runtime error: {detail}")]
    Runtime { detail: String },
    #[error("VM has already been closed")]
    Closed,
}

fn cfg_err(e: impl std::fmt::Display) -> UnkernelError {
    UnkernelError::Config {
        detail: format!("{e:#}"),
    }
}

fn rt_err(e: impl std::fmt::Display) -> UnkernelError {
    UnkernelError::Runtime {
        detail: format!("{e:#}"),
    }
}

/// Interactive host policy decision returned by [`ApprovalDelegate::on_approval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ApprovalAction {
    AllowOnce,
    AllowAlways,
    DenyOnce,
    DenyAlways,
}

impl From<ApprovalAction> for ApprovalDecision {
    fn from(value: ApprovalAction) -> Self {
        match value {
            ApprovalAction::AllowOnce => ApprovalDecision::AllowOnce,
            ApprovalAction::AllowAlways => ApprovalDecision::AllowAlways,
            ApprovalAction::DenyOnce => ApprovalDecision::DenyOnce,
            ApprovalAction::DenyAlways => ApprovalDecision::DenyAlways,
        }
    }
}

/// Guest process metadata captured via host-side SharedMemory VMI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GuestProcess {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub comm: String,
}

/// Interactive approval prompt emitted when `--ask-net`, `--ask-fs-write`, or `--ask-sensitive`
/// triggers (optionally while the guest kernel is paused via `freeze_on_ask`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ApprovalPrompt {
    pub approval_id: u64,
    pub kind: String,
    pub target: String,
    pub detail: Option<String>,
    pub proc_info: Option<GuestProcess>,
}

/// Foreign callback interface for interactive Freeze-on-Ask approvals (e.g. an Android modal dialog).
#[uniffi::export(with_foreign)]
pub trait ApprovalDelegate: Send + Sync {
    fn on_approval(&self, prompt: ApprovalPrompt) -> ApprovalAction;
}

/// Foreign callback interface for structured host-side audit telemetry (JSON strings).
#[uniffi::export(with_foreign)]
pub trait AuditDelegate: Send + Sync {
    fn on_audit_json(&self, event_json: String);
}

/// Boot configuration for [`UnkernelVm::boot`].
///
/// Every VM is **air-gapped by default** (`net = false`, `allow_hosts = []`) until explicitly enabled.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VmOptions {
    /// Guest RAM in MiB (48..=2048; default 128).
    pub memory_mib: u32,
    /// Guest vCPU count (1..=16; default 1).
    pub cpus: u32,
    /// Optional distro name (`"alpine"`, `"debian"`, `"freebsd"`). Defaults to `"alpine"`.
    pub distro: Option<String>,
    /// Optional OCI/Docker image reference (e.g. `"alpine:3.21"`).
    pub image: Option<String>,
    /// Optional directory for pinned kernel/rootfs downloads and `.cwasm` AOT cache.
    pub cache_dir: Option<String>,
    /// Optional private `0700` home directory (useful on Android: pass `context.filesDir`).
    pub home_dir: Option<String>,
    /// Host mounts in `HOST:GUEST[:ro|:rw|:cow]` syntax.
    pub mounts: Vec<String>,
    /// Never perform network fetches for missing kernel/distro artifacts.
    pub offline: bool,
    /// Apply Linux Landlock self-sandboxing when supported (skipped cleanly on Android/macOS/iOS).
    pub sandbox: bool,
    /// Enable outbound user-space networking (air-gapped by default when `false`).
    pub net: bool,
    /// Allow outbound connections to RFC1918/loopback ranges when `net` is enabled.
    pub allow_lan: bool,
    /// Domain/subdomain allowlist for outbound DNS + HTTP/HTTPS (implies `net = true` when non-empty).
    pub allow_hosts: Vec<String>,
    /// TCP port forwards (`[HOST_IP:]HOST_PORT:GUEST_PORT`, defaults to `127.0.0.1`).
    pub port_forwards: Vec<String>,
    /// Trap all outbound HTTP/HTTPS locally with synthetic `200 OK` responses and zero egress.
    pub sinkhole: bool,
    /// Fast-forward idle guest clock sleeps to defeat time-bombs.
    pub time_warp: bool,
    /// Enable zero-MITM Level-3 VMI TLS inspection (implies `net = true`).
    pub vmi_tls: bool,
    /// Optional hard epoch timeout for the VM in milliseconds.
    pub vm_timeout_ms: Option<u64>,
    /// Require host approval before outbound TCP connections (implies `net = true`).
    pub ask_net: bool,
    /// Require host approval before mutating files on mounted 9P directories.
    pub ask_fs_write: bool,
    /// Require host approval before opening sensitive credential paths on mounted 9P dirs.
    pub ask_sensitive_read: bool,
    /// Freeze the entire guest Linux kernel & monotonic clock while waiting for approval.
    pub freeze_on_ask: bool,
}

/// Override options when calling [`UnkernelVm::fork`] or [`UnkernelRamSnapshot::restore`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct RestoreConfig {
    pub mounts: Option<Vec<String>>,
    pub net: Option<bool>,
    pub allow_lan: Option<bool>,
    pub allow_hosts: Option<Vec<String>>,
    pub sinkhole: Option<bool>,
    pub offline: Option<bool>,
    pub vm_timeout_ms: Option<u64>,
}

/// Command execution result returned by [`UnkernelVm::exec`] and [`UnkernelVm::shell`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct ExecOutput {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub pid: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_text: String,
    pub stderr_text: String,
}

/// Boot timing and host memory telemetry for a running VM.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BootStats {
    pub cpus: u32,
    pub module_load_ms: u64,
    pub from_cwasm_cache: bool,
    pub ready_ms: u64,
    pub total_boot_ms: u64,
    pub peak_rss_mib: f64,
}

/// Summary and unified patch for staged changes inside a `:cow` mounted workspace.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DiffSummary {
    pub guest_path: String,
    pub created: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub unified_diff: String,
}

/// Host readiness summary matching `unkernel-rs doctor --json`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DoctorInfo {
    pub version: String,
    pub unkernel_version: String,
    pub os: String,
    pub arch: String,
    pub cache_dir: String,
    pub ready_offline: bool,
    pub landlock_abi: Option<i32>,
}

/// Return the pinned upstream `unkernel` kernel bundle version string.
#[uniffi::export]
pub fn unkernel_version() -> String {
    DEFAULT_UNKERNEL_VERSION.to_string()
}

/// Construct default air-gapped [`VmOptions`] (128 MiB RAM, 1 vCPU, Alpine Linux, zero egress).
#[uniffi::export]
pub fn default_vm_options() -> VmOptions {
    VmOptions {
        memory_mib: 128,
        cpus: 1,
        distro: Some("alpine".to_string()),
        image: None,
        cache_dir: None,
        home_dir: None,
        mounts: Vec::new(),
        offline: false,
        sandbox: false,
        net: false,
        allow_lan: false,
        allow_hosts: Vec::new(),
        port_forwards: Vec::new(),
        sinkhole: false,
        time_warp: false,
        vmi_tls: false,
        vm_timeout_ms: None,
        ask_net: false,
        ask_fs_write: false,
        ask_sensitive_read: false,
        freeze_on_ask: false,
    }
}

/// Construct an empty [`RestoreConfig`] that inherits the parent VM's settings.
#[uniffi::export]
pub fn default_restore_config() -> RestoreConfig {
    RestoreConfig {
        mounts: None,
        net: None,
        allow_lan: None,
        allow_hosts: None,
        sinkhole: None,
        offline: None,
        vm_timeout_ms: None,
    }
}

/// Inspect host readiness, artifact cache status, and Landlock ABI availability.
#[uniffi::export]
pub fn doctor_info(cache_dir: Option<String>) -> DoctorInfo {
    let dir = cache_dir
        .map(PathBuf::from)
        .unwrap_or_else(rs_default_cache_dir);
    let ver_dir = dir.join(format!("v{DEFAULT_UNKERNEL_VERSION}"));
    let ready_offline =
        ver_dir.join("unkernel.wasm").is_file() && ver_dir.join("alpine.erofs").is_file();
    DoctorInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        unkernel_version: DEFAULT_UNKERNEL_VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cache_dir: dir.display().to_string(),
        ready_offline,
        landlock_abi: unkernel_rs::sandbox::probe_landlock_abi(),
    }
}

fn build_restore_options(cfg: Option<RestoreConfig>) -> Result<RestoreOptions, UnkernelError> {
    let mut opts = RestoreOptions::default();
    let Some(cfg) = cfg else {
        return Ok(opts);
    };
    if let Some(specs) = cfg.mounts {
        let mut parsed = Vec::with_capacity(specs.len());
        for s in specs {
            parsed.push(MountSpec::parse(&s).map_err(cfg_err)?);
        }
        opts = opts.mounts(parsed);
    }
    if cfg.net.is_some()
        || cfg.allow_lan.is_some()
        || cfg.allow_hosts.is_some()
        || cfg.sinkhole.is_some()
    {
        let hosts = cfg.allow_hosts.unwrap_or_default();
        let sinkhole = cfg.sinkhole.unwrap_or(false);
        let enabled = cfg.net.unwrap_or(!hosts.is_empty() || sinkhole);
        opts = opts.net(NetConfig {
            enabled,
            allow_lan: cfg.allow_lan.unwrap_or(false),
            allow_hosts: hosts,
            sinkhole,
            ..NetConfig::default()
        });
    }
    if let Some(offline) = cfg.offline {
        opts = opts.offline(offline);
    }
    if let Some(ms) = cfg.vm_timeout_ms {
        opts = opts.vm_timeout(Duration::from_millis(ms));
    }
    Ok(opts)
}

fn make_approval_cb(delegate: Arc<dyn ApprovalDelegate>) -> unkernel_rs::ApprovalCallback {
    Arc::new(move |req: &ApprovalRequest| -> ApprovalDecision {
        let kind = serde_json::to_value(req.kind)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| format!("{:?}", req.kind));
        let proc_info = req.proc.as_ref().map(|p| GuestProcess {
            pid: p.pid,
            tgid: p.tgid,
            ppid: p.ppid,
            comm: p.comm.clone(),
        });
        let prompt = ApprovalPrompt {
            approval_id: req.approval_id,
            kind,
            target: req.target.clone(),
            detail: req.detail.clone(),
            proc_info,
        };
        delegate.on_approval(prompt).into()
    })
}

fn make_audit_cb(delegate: Arc<dyn AuditDelegate>) -> unkernel_rs::AuditCallback {
    Arc::new(move |ev: AuditEvent| {
        if let Ok(json) = serde_json::to_string(&ev) {
            delegate.on_audit_json(json);
        }
    })
}

/// Handle to a live sandboxed Linux 7.x micro-VM.
#[derive(uniffi::Object)]
pub struct UnkernelVm {
    inner: Mutex<Option<RsVm>>,
}

#[uniffi::export]
impl UnkernelVm {
    /// Boot a new Linux 7.x micro-VM with the supplied [`VmOptions`] and optional callbacks.
    #[uniffi::constructor]
    pub fn boot(
        options: VmOptions,
        approval: Option<Arc<dyn ApprovalDelegate>>,
        audit: Option<Arc<dyn AuditDelegate>>,
    ) -> Result<Arc<Self>, UnkernelError> {
        if let Some(ref home) = options.home_dir {
            // SAFETY: callers configuring an Android/mobile app sandbox pass their private
            // `0700` filesDir prior to VM boot so `.cwasm` HMAC keys stay inside app storage.
            unsafe {
                std::env::set_var("HOME", home);
                std::env::set_var("TMPDIR", home);
            }
        }

        let mut mounts = Vec::with_capacity(options.mounts.len());
        for spec in &options.mounts {
            mounts.push(MountSpec::parse(spec).map_err(cfg_err)?);
        }

        let mut port_forwards = Vec::with_capacity(options.port_forwards.len());
        for spec in &options.port_forwards {
            port_forwards.push(PortForward::parse(spec).map_err(cfg_err)?);
        }

        let explicit_egress = options.net
            || options.sinkhole
            || !options.allow_hosts.is_empty()
            || options.vmi_tls
            || options.ask_net;
        let has_forwards = !port_forwards.is_empty();
        let net_cfg = NetConfig {
            enabled: explicit_egress || has_forwards,
            allow_lan: options.allow_lan,
            allow_hosts: options.allow_hosts,
            deny_all_egress: has_forwards && !explicit_egress,
            sinkhole: options.sinkhole,
            port_forwards,
            vmi_tls: options.vmi_tls,
            ..NetConfig::default()
        };

        let monitor_cfg = MonitorConfig {
            audit_enabled: audit.is_some(),
            audit_callback: audit.map(make_audit_cb),
            ask_net: options.ask_net,
            ask_fs_write: options.ask_fs_write,
            ask_sensitive_read: options.ask_sensitive_read,
            freeze_on_ask: options.freeze_on_ask,
            approval_callback: approval.map(make_approval_cb),
            ..MonitorConfig::default()
        };

        let cfg = VmConfig {
            memory_mib: options.memory_mib,
            cpus: options.cpus,
            distro: options.distro,
            image: options.image,
            cache_dir: options.cache_dir.map(PathBuf::from),
            offline: options.offline,
            mounts,
            net: net_cfg,
            monitor: monitor_cfg,
            vm_timeout: options.vm_timeout_ms.map(Duration::from_millis),
            time_warp: options.time_warp,
            sandbox: options.sandbox,
            ..VmConfig::default()
        };

        let vm = RsVm::boot(cfg).map_err(rt_err)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(vm)),
        }))
    }

    /// Execute a program directly (`argv[0]` = program, `argv[1..]` = args) inside the guest.
    pub fn exec(
        &self,
        argv: Vec<String>,
        cwd: Option<String>,
        user: Option<String>,
        timeout_ms: Option<u64>,
    ) -> Result<ExecOutput, UnkernelError> {
        let Some((program, args)) = argv.split_first() else {
            return Err(cfg_err("argv must not be empty"));
        };
        let opts = ExecOptions {
            program: program.clone(),
            args: args.to_vec(),
            cwd,
            user,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms,
            max_buffer_bytes: None,
        };
        self.with_vm(|vm| {
            let res = vm.exec(&opts).map_err(rt_err)?;
            Ok(ExecOutput {
                stdout_text: res.stdout_lossy(),
                stderr_text: res.stderr_lossy(),
                exit_code: res.exit_code,
                signal: res.signal,
                pid: res.pid,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        })
    }

    /// Execute a POSIX shell script (`sh -c <script>`) inside the guest.
    pub fn shell(
        &self,
        script: String,
        user: Option<String>,
        timeout_ms: Option<u64>,
    ) -> Result<ExecOutput, UnkernelError> {
        self.exec(
            vec!["/bin/sh".to_string(), "-c".to_string(), script],
            None,
            user,
            timeout_ms,
        )
    }

    /// Fork the live running VM into an independent clone (~40 ms) with freshly reseeded RNG.
    pub fn fork(&self, restore: Option<RestoreConfig>) -> Result<Arc<UnkernelVm>, UnkernelError> {
        let opts = build_restore_options(restore)?;
        let forked = self.with_vm(|vm| vm.fork_with_options(opts).map_err(rt_err))?;
        Ok(Arc::new(UnkernelVm {
            inner: Mutex::new(Some(forked)),
        }))
    }

    /// Capture an in-memory live-RAM checkpoint (`.ukram` / `KWSNAP1` portable across architectures).
    pub fn ram_snapshot(&self) -> Result<Arc<UnkernelRamSnapshot>, UnkernelError> {
        let snap = self.with_vm(|vm| vm.ram_snapshot().map_err(rt_err))?;
        Ok(Arc::new(UnkernelRamSnapshot { inner: snap }))
    }

    /// Inspect staged file changes and unified patch hunks for a `:cow` mounted workspace.
    pub fn workspace_diff(&self, guest_path: String) -> Result<DiffSummary, UnkernelError> {
        self.with_vm(|vm| {
            let diff = vm.workspace_diff(&guest_path).map_err(rt_err)?;
            let unified_diff = vm.workspace_diff_unified(&guest_path).map_err(rt_err)?;
            Ok(DiffSummary {
                guest_path: diff.guest_path,
                created: diff.created,
                modified: diff.modified,
                deleted: diff.deleted,
                unified_diff,
            })
        })
    }

    /// Commit staged `:cow` edits back to the host directory.
    pub fn commit_workspace(&self, guest_path: String) -> Result<DiffSummary, UnkernelError> {
        self.with_vm(|vm| {
            let unified_diff = vm.workspace_diff_unified(&guest_path).map_err(rt_err)?;
            let diff = vm.commit_workspace(&guest_path).map_err(rt_err)?;
            Ok(DiffSummary {
                guest_path: diff.guest_path,
                created: diff.created,
                modified: diff.modified,
                deleted: diff.deleted,
                unified_diff,
            })
        })
    }

    /// Discard all staged `:cow` edits for the given guest mount path.
    pub fn discard_workspace(&self, guest_path: String) -> Result<(), UnkernelError> {
        self.with_vm(|vm| vm.discard_workspace(&guest_path).map_err(rt_err))
    }

    /// List active guest processes by reading Linux `task_struct` rings directly from SharedMemory.
    pub fn active_processes(&self) -> Result<Vec<GuestProcess>, UnkernelError> {
        self.with_vm(|vm| {
            Ok(vm
                .active_processes()
                .into_iter()
                .map(|p| GuestProcess {
                    pid: p.pid,
                    tgid: p.tgid,
                    ppid: p.ppid,
                    comm: p.comm,
                })
                .collect())
        })
    }

    /// Freeze the guest kernel and monotonic clock; returns `true` if transitioned to paused.
    pub fn pause(&self) -> Result<bool, UnkernelError> {
        self.with_vm(|vm| Ok(vm.pause()))
    }

    /// Resume a paused guest kernel; returns total paused duration in milliseconds if it was paused.
    pub fn resume(&self) -> Result<Option<u64>, UnkernelError> {
        self.with_vm(|vm| Ok(vm.resume()))
    }

    /// Return boot timings and peak host RSS for this VM.
    pub fn boot_stats(&self) -> Result<BootStats, UnkernelError> {
        self.with_vm(|vm| {
            let t = vm.timings();
            Ok(BootStats {
                cpus: t.cpus,
                module_load_ms: t.module_load_ms,
                from_cwasm_cache: t.from_cwasm_cache,
                ready_ms: t.ready_ms,
                total_boot_ms: t.total_boot_ms,
                peak_rss_mib: t.peak_rss_mib,
            })
        })
    }

    /// Shut down the VM and release guest memory immediately (idempotent).
    ///
    /// Note: Kotlin's generated `UnkernelVm` also implements `AutoCloseable` (`use { ... }` /
    /// `close()`), so this explicit method is named `shutdown` to avoid overloading `close()`.
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.take();
        }
    }
}

impl UnkernelVm {
    fn with_vm<T>(
        &self,
        f: impl FnOnce(&RsVm) -> Result<T, UnkernelError>,
    ) -> Result<T, UnkernelError> {
        let guard = self.inner.lock().map_err(|_| rt_err("VM mutex poisoned"))?;
        let vm = guard.as_ref().ok_or(UnkernelError::Closed)?;
        f(vm)
    }
}

/// Portable live-RAM checkpoint (`.ukram` or upstream `KWSNAP1`) transferable across x86_64/ARM64.
#[derive(uniffi::Object)]
pub struct UnkernelRamSnapshot {
    inner: RsRamSnapshot,
}

#[uniffi::export]
impl UnkernelRamSnapshot {
    /// Load a `.ukram` or upstream `KWSNAP1` checkpoint file from disk.
    #[uniffi::constructor]
    pub fn load(path: String) -> Result<Arc<Self>, UnkernelError> {
        let snap = RsRamSnapshot::load(&path).map_err(rt_err)?;
        Ok(Arc::new(Self { inner: snap }))
    }

    /// Save this checkpoint as gzip-compressed `.ukram`.
    pub fn save(&self, path: String) -> Result<(), UnkernelError> {
        self.inner.save(&path).map_err(rt_err)
    }

    /// Save this checkpoint as uncompressed `UKRM3` for minimum restore latency.
    pub fn save_uncompressed(&self, path: String) -> Result<(), UnkernelError> {
        self.inner.save_uncompressed(&path).map_err(rt_err)
    }

    /// Save this checkpoint as upstream `KWSNAP1` (compatible with Node `unkernel` & `wasmkernel`).
    pub fn save_kwsnap(&self, path: String) -> Result<(), UnkernelError> {
        self.inner.save_kwsnap(&path).map_err(rt_err)
    }

    /// Number of guest RAM bytes captured in this checkpoint.
    pub fn saved_bytes(&self) -> u64 {
        self.inner.saved_bytes() as u64
    }

    /// Restore a live running VM from this checkpoint (~40 ms).
    pub fn restore(
        &self,
        restore: Option<RestoreConfig>,
    ) -> Result<Arc<UnkernelVm>, UnkernelError> {
        let opts = build_restore_options(restore)?;
        let vm = self.inner.restore_with_options(opts).map_err(rt_err)?;
        Ok(Arc::new(UnkernelVm {
            inner: Mutex::new(Some(vm)),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestApproval {
        calls: AtomicUsize,
        action: ApprovalAction,
    }

    impl ApprovalDelegate for TestApproval {
        fn on_approval(&self, _prompt: ApprovalPrompt) -> ApprovalAction {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.action
        }
    }

    struct TestAudit {
        events: Mutex<Vec<String>>,
    }

    impl AuditDelegate for TestAudit {
        fn on_audit_json(&self, event_json: String) {
            self.events.lock().unwrap().push(event_json);
        }
    }

    #[test]
    fn doctor_and_defaults_work() {
        let opts = default_vm_options();
        assert!(!opts.net);
        assert_eq!(opts.memory_mib, 128);
        assert_eq!(opts.cpus, 1);

        let info = doctor_info(None);
        assert_eq!(info.unkernel_version, DEFAULT_UNKERNEL_VERSION);
        assert!(!info.os.is_empty());
    }

    #[test]
    fn live_vm_cow_and_freeze_on_ask_callbacks() {
        let info = doctor_info(None);
        if !info.ready_offline {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("orig.txt"), "hello-uniffi\n").unwrap();

        let approval = Arc::new(TestApproval {
            calls: AtomicUsize::new(0),
            action: ApprovalAction::AllowOnce,
        });
        let audit = Arc::new(TestAudit {
            events: Mutex::new(Vec::new()),
        });

        let mut opts = default_vm_options();
        opts.offline = true;
        opts.mounts = vec![format!("{}:/work:cow", tmp.path().display())];
        opts.ask_fs_write = true;
        opts.freeze_on_ask = true;

        let vm = UnkernelVm::boot(opts, Some(approval.clone()), Some(audit.clone())).unwrap();
        let res = vm
            .shell(
                "cat /work/orig.txt && echo staged > /work/new.txt".to_string(),
                None,
                Some(15_000),
            )
            .unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert!(res.stdout_text.contains("hello-uniffi"));
        assert!(
            approval.calls.load(Ordering::SeqCst) >= 1,
            "Freeze-on-Ask ApprovalDelegate should be invoked on /work write"
        );
        assert!(
            !audit.events.lock().unwrap().is_empty(),
            "AuditDelegate should receive JSON audit events"
        );

        let diff = vm.workspace_diff("/work".to_string()).unwrap();
        assert!(diff.created.iter().any(|p| p.ends_with("new.txt")));
        assert!(diff.unified_diff.contains("+staged"));
        assert!(!tmp.path().join("new.txt").exists());

        // Commit staged :cow edit back to host
        vm.commit_workspace("/work".to_string()).unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("new.txt")).unwrap(),
            "staged\n"
        );

        vm.shutdown();
        assert!(matches!(
            vm.shell("true".to_string(), None, None),
            Err(UnkernelError::Closed)
        ));
    }

    #[test]
    fn live_vm_fork_and_kwsnap_restore_with_cow_mount() {
        let info = doctor_info(None);
        if !info.ready_offline {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("seed.txt"), "from-host\n").unwrap();

        let mut opts = default_vm_options();
        opts.offline = true;

        let vm = UnkernelVm::boot(opts, None, None).unwrap();
        let r = vm
            .shell("echo ready > /tmp/s.txt".to_string(), None, Some(15_000))
            .unwrap();
        assert_eq!(r.exit_code, Some(0));

        // 1. Live 1-line fork
        let forked = vm.fork(None).unwrap();
        let f_res = forked
            .shell("cat /tmp/s.txt".to_string(), None, Some(15_000))
            .unwrap();
        assert_eq!(f_res.stdout_text.trim(), "ready");
        forked.shutdown();

        // 2. Portable KWSNAP1 round-trip with :cow mount attached on restore
        let snap = vm.ram_snapshot().unwrap();
        assert!(snap.saved_bytes() > 0);
        let kwsnap_path = tmp.path().join("warm.kwsnap");
        snap.save_kwsnap(kwsnap_path.display().to_string()).unwrap();
        vm.shutdown();

        let reloaded = UnkernelRamSnapshot::load(kwsnap_path.display().to_string()).unwrap();
        let mut restore = default_restore_config();
        restore.mounts = Some(vec![format!("{}:/work:cow", tmp.path().display())]);
        let restored = reloaded.restore(Some(restore)).unwrap();
        let r_res = restored
            .shell(
                "cat /tmp/s.txt && cat /work/seed.txt".to_string(),
                None,
                Some(15_000),
            )
            .unwrap();
        assert!(r_res.stdout_text.contains("ready"));
        assert!(r_res.stdout_text.contains("from-host"));
        restored.shutdown();
    }
}
