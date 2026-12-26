//! Python bindings for `unkernel-rs` via PyO3 (`abi3-py39`).

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use unkernel_rs::{
    ApprovalDecision, ApprovalRequest, AuditEvent, BootTimings as RsBootTimings,
    DEFAULT_UNKERNEL_VERSION, ExecOptions, ExecResult as RsExecResult, MonitorConfig, MountSpec,
    NetConfig, PortForward, ProcInfo as RsProcInfo, RamSnapshot as RsRamSnapshot, RestoreOptions,
    StepMeta as RsStepMeta, TimelineConfig as RsTimelineConfig,
    TimelineRecorder as RsTimelineRecorder, Vm as RsVm, VmConfig, VmPool as RsVmPool,
    VmSnapshot as RsVmSnapshot, VsockStream as RsVsockStream, WorkspaceDiff as RsWorkspaceDiff,
    default_cache_dir as rs_default_cache_dir, diff_ram_files as rs_diff_ram_files,
    diff_ram_snapshots as rs_diff_ram_snapshots, open_audit_file,
};

fn to_py_err(e: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(format!("{e:#}"))
}

fn parse_decision(s: &str) -> PyResult<ApprovalDecision> {
    match s.trim().to_ascii_lowercase().as_str() {
        "allow_once" | "allow" => Ok(ApprovalDecision::AllowOnce),
        "allow_always" => Ok(ApprovalDecision::AllowAlways),
        "deny_once" | "deny" => Ok(ApprovalDecision::DenyOnce),
        "deny_always" => Ok(ApprovalDecision::DenyAlways),
        other => Err(PyValueError::new_err(format!(
            "invalid approval decision {other:?}; expected allow_once, allow_always, deny_once, or deny_always"
        ))),
    }
}

fn json_str_to_py(py: Python<'_>, json_str: &str) -> PyResult<Py<PyAny>> {
    let json_mod = py.import("json")?;
    let obj = json_mod.call_method1("loads", (json_str,))?;
    Ok(obj.unbind())
}

fn build_py_restore_options(
    mounts: Option<Vec<String>>,
    net: Option<bool>,
    allow_lan: Option<bool>,
    allow_hosts: Option<Vec<String>>,
    sinkhole: Option<bool>,
    offline: Option<bool>,
    vm_timeout_ms: Option<u64>,
) -> PyResult<RestoreOptions> {
    let mut opts = RestoreOptions::default();
    if let Some(specs) = mounts {
        let mut parsed = Vec::with_capacity(specs.len());
        for s in specs {
            parsed.push(MountSpec::parse(&s).map_err(to_py_err)?);
        }
        opts = opts.mounts(parsed);
    }
    if net.is_some() || allow_lan.is_some() || allow_hosts.is_some() || sinkhole.is_some() {
        let hosts = allow_hosts.unwrap_or_default();
        let sk = sinkhole.unwrap_or(false);
        let enabled = net.unwrap_or(!hosts.is_empty() || sk);
        opts = opts.net(NetConfig {
            enabled,
            allow_lan: allow_lan.unwrap_or(false),
            allow_hosts: hosts,
            sinkhole: sk,
            ..NetConfig::default()
        });
    }
    if let Some(off) = offline {
        opts = opts.offline(off);
    }
    if let Some(ms) = vm_timeout_ms {
        opts = opts.vm_timeout(Duration::from_millis(ms));
    }
    Ok(opts)
}

const MAX_VSOCK_READ_BYTES: usize = 16 * 1024 * 1024;

fn deadline_from_ms(timeout_ms: Option<u64>) -> PyResult<Option<std::time::Instant>> {
    match timeout_ms {
        Some(ms) => std::time::Instant::now()
            .checked_add(Duration::from_millis(ms))
            .map(Some)
            .ok_or_else(|| PyValueError::new_err("timeout_ms exceeds representable deadline")),
        None => Ok(None),
    }
}

fn open_keylog_file(path: &str) -> PyResult<Arc<Mutex<std::fs::File>>> {
    let p = PathBuf::from(path);
    if let Some(parent) = p.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(to_py_err)?;
    }
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .map_err(to_py_err)?;
    Ok(Arc::new(Mutex::new(f)))
}

fn make_audit_callback(cb: Py<PyAny>) -> unkernel_rs::AuditCallback {
    let cb = Arc::new(cb);
    Arc::new(move |ev: AuditEvent| {
        if let Ok(json_str) = serde_json::to_string(&ev) {
            let _ = Python::try_attach(|py| {
                if let Ok(dict) = json_str_to_py(py, &json_str)
                    && let Err(err) = cb.call1(py, (dict,))
                {
                    err.write_unraisable(py, None);
                }
            });
        }
    })
}

fn make_approval_callback(cb: Py<PyAny>) -> unkernel_rs::ApprovalCallback {
    let cb = Arc::new(cb);
    Arc::new(move |req: &ApprovalRequest| -> ApprovalDecision {
        let json_str = match serde_json::to_string(req) {
            Ok(s) => s,
            Err(_) => return ApprovalDecision::DenyOnce,
        };
        Python::try_attach(|py| {
            let Ok(dict) = json_str_to_py(py, &json_str) else {
                return ApprovalDecision::DenyOnce;
            };
            match cb.call1(py, (dict,)) {
                Ok(res) => {
                    if let Ok(b) = res.extract::<bool>(py) {
                        if b {
                            ApprovalDecision::AllowOnce
                        } else {
                            ApprovalDecision::DenyOnce
                        }
                    } else if let Ok(s) = res.extract::<String>(py) {
                        parse_decision(&s).unwrap_or(ApprovalDecision::DenyOnce)
                    } else {
                        ApprovalDecision::DenyOnce
                    }
                }
                Err(err) => {
                    err.write_unraisable(py, None);
                    ApprovalDecision::DenyOnce
                }
            }
        })
        .unwrap_or(ApprovalDecision::DenyOnce)
    })
}

#[allow(clippy::too_many_arguments)]
fn build_net_config(
    net: bool,
    allow_lan: bool,
    allow_hosts: Option<Vec<String>>,
    port_forwards: Option<Vec<String>>,
    vmi_tls: bool,
    tls_keylog: Option<String>,
    mitm_tls: bool,
    mitm_insecure_upstream: bool,
    sinkhole: bool,
    ask_net: bool,
) -> PyResult<NetConfig> {
    let (explicit_empty_allow_hosts, allow_hosts) = match allow_hosts {
        Some(v) if v.is_empty() => (true, v),
        Some(v) => (false, v),
        None => (false, Vec::new()),
    };
    let mut parsed_fwds = Vec::new();
    if let Some(specs) = port_forwards {
        for spec in specs {
            parsed_fwds.push(PortForward::parse(&spec).map_err(PyValueError::new_err)?);
        }
    }
    let tls_keylog_file = tls_keylog.as_deref().map(open_keylog_file).transpose()?;
    let vmi_tls = vmi_tls || tls_keylog_file.is_some();
    let explicit_egress =
        net || sinkhole || !allow_hosts.is_empty() || vmi_tls || mitm_tls || ask_net;
    let has_port_forwards = !parsed_fwds.is_empty();
    let deny_all_egress = explicit_empty_allow_hosts || (has_port_forwards && !explicit_egress);
    let enabled = explicit_egress || deny_all_egress || has_port_forwards;
    Ok(NetConfig {
        enabled,
        allow_lan,
        allow_hosts,
        deny_all_egress,
        sinkhole,
        port_forwards: parsed_fwds,
        vmi_tls,
        tls_keylog_file,
        mitm_tls,
        mitm_insecure_upstream,
        secrets: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn patch_net_config(
    base: &NetConfig,
    net: Option<bool>,
    allow_lan: Option<bool>,
    allow_hosts: Option<Vec<String>>,
    port_forwards: Option<Vec<String>>,
    vmi_tls: Option<bool>,
    tls_keylog: Option<String>,
    mitm_tls: Option<bool>,
    mitm_insecure_upstream: Option<bool>,
    sinkhole: Option<bool>,
    ask_net: Option<bool>,
) -> PyResult<Option<NetConfig>> {
    let any_net_override = net.is_some()
        || allow_lan.is_some()
        || allow_hosts.is_some()
        || port_forwards.is_some()
        || vmi_tls.is_some()
        || tls_keylog.is_some()
        || mitm_tls.is_some()
        || mitm_insecure_upstream.is_some()
        || sinkhole.is_some()
        || matches!(ask_net, Some(true));
    if !any_net_override {
        return Ok(None);
    }

    let mut cfg = base.clone();
    let explicit_empty_allow_hosts = allow_hosts.as_ref().is_some_and(|v| v.is_empty());
    let explicit_egress_override = matches!(net, Some(true))
        || matches!(sinkhole, Some(true))
        || allow_hosts.as_ref().is_some_and(|v| !v.is_empty())
        || matches!(vmi_tls, Some(true))
        || tls_keylog.is_some()
        || matches!(mitm_tls, Some(true))
        || matches!(ask_net, Some(true));

    if let Some(v) = allow_lan {
        cfg.allow_lan = v;
    }
    if let Some(hosts) = allow_hosts {
        if hosts.is_empty() {
            cfg.deny_all_egress = true;
            cfg.allow_hosts = hosts;
        } else {
            cfg.deny_all_egress = false;
            cfg.allow_hosts = hosts;
        }
    }
    if let Some(specs) = port_forwards {
        let mut parsed_fwds = Vec::with_capacity(specs.len());
        for spec in specs {
            parsed_fwds.push(PortForward::parse(&spec).map_err(PyValueError::new_err)?);
        }
        cfg.port_forwards = parsed_fwds;
    }
    if let Some(v) = vmi_tls {
        cfg.vmi_tls = v;
    }
    if let Some(path) = tls_keylog {
        cfg.tls_keylog_file = Some(open_keylog_file(&path)?);
        cfg.vmi_tls = true;
    }
    if let Some(v) = mitm_tls {
        cfg.mitm_tls = v;
    }
    if let Some(v) = mitm_insecure_upstream {
        cfg.mitm_insecure_upstream = v;
    }
    if let Some(v) = sinkhole {
        cfg.sinkhole = v;
    }

    match net {
        Some(false) => {
            cfg.enabled = false;
        }
        Some(true) => {
            cfg.enabled = true;
            if !explicit_empty_allow_hosts {
                cfg.deny_all_egress = false;
            }
        }
        None => {
            if explicit_egress_override || explicit_empty_allow_hosts {
                cfg.enabled = true;
            } else if !cfg.port_forwards.is_empty() && !cfg.enabled {
                cfg.enabled = true;
                cfg.deny_all_egress = true;
            }
        }
    }

    Ok(Some(cfg))
}

#[allow(clippy::too_many_arguments)]
fn patch_monitor_config(
    base: &MonitorConfig,
    audit: Option<bool>,
    audit_file: Option<String>,
    on_audit: Option<Py<PyAny>>,
    ask_net: Option<bool>,
    ask_fs_write: Option<bool>,
    ask_sensitive_read: Option<bool>,
    freeze_on_ask: Option<bool>,
    on_approval: Option<Py<PyAny>>,
) -> PyResult<Option<MonitorConfig>> {
    let any_monitor_override = audit.is_some()
        || audit_file.is_some()
        || on_audit.is_some()
        || ask_net.is_some()
        || ask_fs_write.is_some()
        || ask_sensitive_read.is_some()
        || freeze_on_ask.is_some()
        || on_approval.is_some();
    if !any_monitor_override {
        return Ok(None);
    }

    let mut cfg = base.clone();
    if let Some(v) = audit {
        cfg.audit_enabled = v;
    }
    if let Some(path) = audit_file {
        cfg.audit_file = Some(open_audit_file(&PathBuf::from(path)).map_err(to_py_err)?);
    }
    if let Some(cb) = on_audit {
        cfg.audit_callback = Some(make_audit_callback(cb));
    }
    if let Some(v) = ask_net {
        cfg.ask_net = v;
    }
    if let Some(v) = ask_fs_write {
        cfg.ask_fs_write = v;
    }
    if let Some(v) = ask_sensitive_read {
        cfg.ask_sensitive_read = v;
    }
    if let Some(v) = freeze_on_ask {
        cfg.freeze_on_ask = v;
    }
    if let Some(cb) = on_approval {
        cfg.approval_callback = Some(make_approval_callback(cb));
    }
    if audit.is_none() {
        cfg.audit_enabled = cfg.audit_enabled
            || cfg.audit_file.is_some()
            || cfg.audit_callback.is_some()
            || cfg.ask_net
            || cfg.ask_fs_write
            || cfg.ask_sensitive_read;
    }
    Ok(Some(cfg))
}

#[allow(clippy::too_many_arguments)]
fn build_monitor_config(
    audit: bool,
    audit_file: Option<String>,
    on_audit: Option<Py<PyAny>>,
    ask_net: bool,
    ask_fs_write: bool,
    ask_sensitive_read: bool,
    freeze_on_ask: bool,
    on_approval: Option<Py<PyAny>>,
) -> PyResult<MonitorConfig> {
    let audit_file = if let Some(path) = audit_file {
        Some(open_audit_file(&PathBuf::from(path)).map_err(to_py_err)?)
    } else {
        None
    };
    let audit_callback = on_audit.map(make_audit_callback);
    let approval_callback = on_approval.map(make_approval_callback);
    let audit_enabled = audit
        || audit_file.is_some()
        || audit_callback.is_some()
        || ask_net
        || ask_fs_write
        || ask_sensitive_read;
    Ok(MonitorConfig {
        audit_callback,
        audit_file,
        audit_enabled,
        ask_net,
        ask_fs_write,
        ask_sensitive_read,
        freeze_on_ask,
        approval_callback,
    })
}

/// Captured output and exit status from running a command inside a guest VM.
#[pyclass(name = "ExecResult", from_py_object)]
#[derive(Clone)]
pub struct PyExecResult {
    inner: RsExecResult,
}

#[pymethods]
impl PyExecResult {
    #[getter]
    fn stdout<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.stdout)
    }

    #[getter]
    fn stderr<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.stderr)
    }

    #[getter]
    fn stdout_text(&self) -> String {
        self.inner.stdout_lossy()
    }

    #[getter]
    fn stderr_text(&self) -> String {
        self.inner.stderr_lossy()
    }

    #[getter]
    fn exit_code(&self) -> Option<i32> {
        self.inner.exit_code
    }

    #[getter]
    fn signal(&self) -> Option<i32> {
        self.inner.signal
    }

    #[getter]
    fn pid(&self) -> u32 {
        self.inner.pid
    }

    #[getter]
    fn ok(&self) -> bool {
        self.inner.exit_code == Some(0) && self.inner.signal.is_none()
    }

    fn __repr__(&self) -> String {
        format!(
            "ExecResult(exit_code={:?}, signal={:?}, pid={}, stdout_bytes={}, stderr_bytes={})",
            self.inner.exit_code,
            self.inner.signal,
            self.inner.pid,
            self.inner.stdout.len(),
            self.inner.stderr.len()
        )
    }
}

/// Summary of staged changes inside a Copy-on-Write (`:cow`) 9P workspace.
#[pyclass(name = "WorkspaceDiff", from_py_object)]
#[derive(Clone)]
pub struct PyWorkspaceDiff {
    inner: RsWorkspaceDiff,
}

#[pymethods]
impl PyWorkspaceDiff {
    #[getter]
    fn guest_path(&self) -> &str {
        &self.inner.guest_path
    }

    #[getter]
    fn created(&self) -> Vec<String> {
        self.inner.created.clone()
    }

    #[getter]
    fn modified(&self) -> Vec<String> {
        self.inner.modified.clone()
    }

    #[getter]
    fn deleted(&self) -> Vec<String> {
        self.inner.deleted.clone()
    }

    #[getter]
    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn __repr__(&self) -> String {
        format!(
            "WorkspaceDiff(guest_path={:?}, created={}, modified={}, deleted={})",
            self.inner.guest_path,
            self.inner.created.len(),
            self.inner.modified.len(),
            self.inner.deleted.len()
        )
    }
}

/// Live guest Linux process metadata read directly from Wasm SharedMemory (Level-3 VMI).
#[pyclass(name = "ProcInfo", from_py_object)]
#[derive(Clone)]
pub struct PyProcInfo {
    inner: RsProcInfo,
}

#[pymethods]
impl PyProcInfo {
    #[getter]
    fn pid(&self) -> u32 {
        self.inner.pid
    }

    #[getter]
    fn tgid(&self) -> u32 {
        self.inner.tgid
    }

    #[getter]
    fn ppid(&self) -> u32 {
        self.inner.ppid
    }

    #[getter]
    fn comm(&self) -> &str {
        &self.inner.comm
    }

    fn __repr__(&self) -> String {
        format!(
            "ProcInfo(pid={}, ppid={}, comm={:?})",
            self.inner.pid, self.inner.ppid, self.inner.comm
        )
    }
}

/// Boot and AOT load timing telemetry for a VM.
#[pyclass(name = "BootTimings", from_py_object)]
#[derive(Clone)]
pub struct PyBootTimings {
    inner: RsBootTimings,
}

#[pymethods]
impl PyBootTimings {
    #[getter]
    fn cpus(&self) -> u32 {
        self.inner.cpus
    }

    #[getter]
    fn module_load_ms(&self) -> u64 {
        self.inner.module_load_ms
    }

    #[getter]
    #[allow(clippy::wrong_self_convention)]
    fn from_cwasm_cache(&self) -> bool {
        self.inner.from_cwasm_cache
    }

    #[getter]
    fn ready_ms(&self) -> u64 {
        self.inner.ready_ms
    }

    #[getter]
    fn total_boot_ms(&self) -> u64 {
        self.inner.total_boot_ms
    }

    #[getter]
    fn peak_rss_mib(&self) -> f64 {
        self.inner.peak_rss_mib
    }

    fn __repr__(&self) -> String {
        format!(
            "BootTimings(total_boot_ms={}, ready_ms={}, from_cwasm_cache={}, peak_rss_mib={:.1})",
            self.inner.total_boot_ms,
            self.inner.ready_ms,
            self.inner.from_cwasm_cache,
            self.inner.peak_rss_mib
        )
    }
}

/// Forkable in-memory snapshot of a VM's ext4 disk overlay and `:cow` 9P workspaces.
#[pyclass(name = "VmSnapshot")]
pub struct PyVmSnapshot {
    inner: RsVmSnapshot,
}

#[pymethods]
impl PyVmSnapshot {
    /// Save this snapshot to a portable gzip-compressed `.uksnap` file on disk.
    fn save(&self, py: Python<'_>, path: String) -> PyResult<()> {
        let snap = self.inner.clone();
        py.detach(move || snap.save(&path)).map_err(to_py_err)
    }

    /// Load a portable `.uksnap` file previously created by `VmSnapshot.save()`.
    #[staticmethod]
    #[pyo3(signature = (path, *, mounts=None, data_disk=None, bundle_file=None, distro_file=None, image=None, cpus=1, memory_mib=128, kernel_version=None))]
    #[allow(clippy::too_many_arguments)]
    fn load(
        py: Python<'_>,
        path: String,
        mounts: Option<Vec<String>>,
        data_disk: Option<PathBuf>,
        bundle_file: Option<PathBuf>,
        distro_file: Option<PathBuf>,
        image: Option<String>,
        cpus: u32,
        memory_mib: u32,
        kernel_version: Option<String>,
    ) -> PyResult<Self> {
        let mounts = mounts
            .unwrap_or_default()
            .into_iter()
            .map(|s| MountSpec::parse(&s).map_err(to_py_err))
            .collect::<PyResult<Vec<_>>>()?;
        let local = VmConfig {
            mounts,
            data_disk,
            bundle_file,
            distro_file,
            image,
            cpus,
            memory_mib,
            unkernel_version: kernel_version.unwrap_or_else(|| DEFAULT_UNKERNEL_VERSION.into()),
            offline: true,
            ..VmConfig::default()
        };
        let snap = py
            .detach(move || RsVmSnapshot::load_with_config(&path, &local))
            .map_err(to_py_err)?;
        Ok(Self { inner: snap })
    }

    /// Boot an independent branch VM from this snapshot, optionally overriding network
    /// or monitoring/approval policies while preserving inherited parent settings.
    #[pyo3(signature = (
        *,
        net=None,
        allow_lan=None,
        allow_hosts=None,
        port_forwards=None,
        vmi_tls=None,
        tls_keylog=None,
        mitm_tls=None,
        mitm_insecure_upstream=None,
        sinkhole=None,
        audit=None,
        audit_file=None,
        on_audit=None,
        ask_net=None,
        ask_fs_write=None,
        ask_sensitive_read=None,
        freeze_on_ask=None,
        on_approval=None,
        time_warp=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn branch(
        &self,
        py: Python<'_>,
        net: Option<bool>,
        allow_lan: Option<bool>,
        allow_hosts: Option<Vec<String>>,
        port_forwards: Option<Vec<String>>,
        vmi_tls: Option<bool>,
        tls_keylog: Option<String>,
        mitm_tls: Option<bool>,
        mitm_insecure_upstream: Option<bool>,
        sinkhole: Option<bool>,
        audit: Option<bool>,
        audit_file: Option<String>,
        on_audit: Option<Py<PyAny>>,
        ask_net: Option<bool>,
        ask_fs_write: Option<bool>,
        ask_sensitive_read: Option<bool>,
        freeze_on_ask: Option<bool>,
        on_approval: Option<Py<PyAny>>,
        time_warp: Option<bool>,
    ) -> PyResult<PyVm> {
        let net_override = patch_net_config(
            self.inner.base_net_config(),
            net,
            allow_lan,
            allow_hosts,
            port_forwards,
            vmi_tls,
            tls_keylog,
            mitm_tls,
            mitm_insecure_upstream,
            sinkhole,
            ask_net,
        )?;
        let monitor_override = patch_monitor_config(
            self.inner.base_monitor_config(),
            audit,
            audit_file,
            on_audit,
            ask_net,
            ask_fs_write,
            ask_sensitive_read,
            freeze_on_ask,
            on_approval,
        )?;

        let snap = match time_warp {
            Some(tw) => self.inner.with_time_warp(tw),
            None => self.inner.clone(),
        };
        let vm = py
            .detach(move || snap.boot_branch(net_override, monitor_override))
            .map_err(to_py_err)?;
        Ok(PyVm {
            inner: Mutex::new(Some(Arc::new(vm))),
        })
    }

    /// Create a pre-warmed `VmPool` of ready-to-exec branch VMs for sub-millisecond `pool.acquire()`.
    #[pyo3(signature = (
        size=2,
        *,
        net=None,
        allow_lan=None,
        allow_hosts=None,
        port_forwards=None,
        vmi_tls=None,
        tls_keylog=None,
        mitm_tls=None,
        mitm_insecure_upstream=None,
        sinkhole=None,
        audit=None,
        audit_file=None,
        on_audit=None,
        ask_net=None,
        ask_fs_write=None,
        ask_sensitive_read=None,
        freeze_on_ask=None,
        on_approval=None,
        time_warp=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn warm_pool(
        &self,
        py: Python<'_>,
        size: usize,
        net: Option<bool>,
        allow_lan: Option<bool>,
        allow_hosts: Option<Vec<String>>,
        port_forwards: Option<Vec<String>>,
        vmi_tls: Option<bool>,
        tls_keylog: Option<String>,
        mitm_tls: Option<bool>,
        mitm_insecure_upstream: Option<bool>,
        sinkhole: Option<bool>,
        audit: Option<bool>,
        audit_file: Option<String>,
        on_audit: Option<Py<PyAny>>,
        ask_net: Option<bool>,
        ask_fs_write: Option<bool>,
        ask_sensitive_read: Option<bool>,
        freeze_on_ask: Option<bool>,
        on_approval: Option<Py<PyAny>>,
        time_warp: Option<bool>,
    ) -> PyResult<PyVmPool> {
        let net_override = patch_net_config(
            self.inner.base_net_config(),
            net,
            allow_lan,
            allow_hosts,
            port_forwards,
            vmi_tls,
            tls_keylog,
            mitm_tls,
            mitm_insecure_upstream,
            sinkhole,
            ask_net,
        )?;
        let monitor_override = patch_monitor_config(
            self.inner.base_monitor_config(),
            audit,
            audit_file,
            on_audit,
            ask_net,
            ask_fs_write,
            ask_sensitive_read,
            freeze_on_ask,
            on_approval,
        )?;

        let snap = match time_warp {
            Some(tw) => self.inner.with_time_warp(tw),
            None => self.inner.clone(),
        };
        let pool = py
            .detach(move || snap.warm_pool(size, net_override, monitor_override))
            .map_err(to_py_err)?;
        Ok(PyVmPool {
            inner: Mutex::new(Some(pool)),
        })
    }
}

/// Pool of pre-warmed branch VMs backed by a `VmSnapshot` for sub-millisecond `acquire()`.
#[pyclass(name = "VmPool")]
pub struct PyVmPool {
    inner: Mutex<Option<RsVmPool>>,
}

impl Drop for PyVmPool {
    fn drop(&mut self) {
        let pool = match self.inner.get_mut() {
            Ok(slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(pool) = pool {
            let mut slot = Some(pool);
            let detached = Python::try_attach(|py| {
                if let Some(p) = slot.take() {
                    py.detach(move || p.shutdown());
                }
            })
            .is_some();
            if !detached && let Some(p) = slot.take() {
                let _ = std::thread::Builder::new()
                    .name("unkernel-py-pool-drop".into())
                    .spawn(move || p.shutdown());
            }
        }
    }
}

#[pymethods]
impl PyVmPool {
    /// Acquire a ready-to-exec warm `Vm` from the pool (sub-millisecond when warmed).
    fn acquire(&self, py: Python<'_>) -> PyResult<PyVm> {
        // Take a brief lock only to verify the pool is open; acquire() itself may boot a fallback
        // branch if drained, so release the GIL while acquiring.
        let vm = py.detach(|| {
            let guard = self.inner.lock().unwrap();
            let pool = guard
                .as_ref()
                .ok_or_else(|| PyRuntimeError::new_err("VmPool has already been shut down"))?;
            pool.acquire().map_err(to_py_err)
        })?;
        Ok(PyVm {
            inner: Mutex::new(Some(Arc::new(vm))),
        })
    }

    #[getter]
    fn available(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .map(|p| p.available())
            .unwrap_or(0)
    }

    #[getter]
    fn target_size(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .map(|p| p.target_size())
            .unwrap_or(0)
    }

    /// Stop background replenishment and cleanly shut down all pre-warmed VMs.
    fn shutdown(&self, py: Python<'_>) {
        let pool = self.inner.lock().unwrap().take();
        if let Some(p) = pool {
            py.detach(move || p.shutdown());
        }
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) {
        self.shutdown(py);
    }

    fn __repr__(&self) -> String {
        let guard = self.inner.lock().unwrap();
        match guard.as_ref() {
            Some(p) => format!(
                "VmPool(available={}, target_size={})",
                p.available(),
                p.target_size()
            ),
            None => "VmPool(closed)".to_string(),
        }
    }
}

/// A live disposable Linux 7.x micro-VM running inside Wasmtime.
#[pyclass(name = "Vm")]
pub struct PyVm {
    inner: Mutex<Option<Arc<RsVm>>>,
}

impl Drop for PyVm {
    fn drop(&mut self) {
        let vm = match self.inner.get_mut() {
            Ok(slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(vm) = vm {
            let mut slot = Some(vm);
            let detached = Python::try_attach(|py| {
                if let Some(v) = slot.take() {
                    py.detach(move || v.shutdown());
                }
            })
            .is_some();
            if !detached && let Some(v) = slot.take() {
                let _ = std::thread::Builder::new()
                    .name("unkernel-py-vm-drop".into())
                    .spawn(move || v.shutdown());
            }
        }
    }
}

impl PyVm {
    fn with_vm<T>(&self, f: impl FnOnce(&RsVm) -> PyResult<T>) -> PyResult<T> {
        let vm = self
            .inner
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or_else(|| PyRuntimeError::new_err("VM has already been shut down"))?;
        f(&vm)
    }
}

#[pymethods]
impl PyVm {
    /// Boot a new Linux VM inside Wasmtime.
    ///
    /// Air-gapped by default (`net=False`). Pass `mounts=["/host/dir:/work:cow"]` for
    /// Copy-on-Write workspace isolation, or `vmi_tls=True` for zero-MITM TLS inspection.
    #[new]
    #[pyo3(signature = (
        *,
        memory_mib=128,
        cpus=1,
        distro="alpine",
        distro_file=None,
        image=None,
        bundle_file=None,
        cache_dir=None,
        unkernel_version=None,
        offline=false,
        rebuild_cache=false,
        no_disk_cache=false,
        jit=true,
        mounts=None,
        data_disk=None,
        data_disk_ro=false,
        data_disk_snapshot=false,
        net=false,
        allow_lan=false,
        allow_hosts=None,
        port_forwards=None,
        vmi_tls=false,
        tls_keylog=None,
        mitm_tls=false,
        mitm_insecure_upstream=false,
        sinkhole=false,
        audit=false,
        audit_file=None,
        on_audit=None,
        ask_net=false,
        ask_fs_write=false,
        ask_sensitive_read=false,
        freeze_on_ask=false,
        on_approval=None,
        vm_timeout_ms=None,
        time_warp=false,
        sandbox=false,
        require_sandbox=false,
        forward_console=false,
        tcp_console=None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        memory_mib: u32,
        cpus: u32,
        distro: Option<&str>,
        distro_file: Option<String>,
        image: Option<String>,
        bundle_file: Option<String>,
        cache_dir: Option<String>,
        unkernel_version: Option<String>,
        offline: bool,
        rebuild_cache: bool,
        no_disk_cache: bool,
        jit: bool,
        mounts: Option<Vec<String>>,
        data_disk: Option<String>,
        data_disk_ro: bool,
        data_disk_snapshot: bool,
        net: bool,
        allow_lan: bool,
        allow_hosts: Option<Vec<String>>,
        port_forwards: Option<Vec<String>>,
        vmi_tls: bool,
        tls_keylog: Option<String>,
        mitm_tls: bool,
        mitm_insecure_upstream: bool,
        sinkhole: bool,
        audit: bool,
        audit_file: Option<String>,
        on_audit: Option<Py<PyAny>>,
        ask_net: bool,
        ask_fs_write: bool,
        ask_sensitive_read: bool,
        freeze_on_ask: bool,
        on_approval: Option<Py<PyAny>>,
        vm_timeout_ms: Option<u64>,
        time_warp: bool,
        sandbox: bool,
        require_sandbox: bool,
        forward_console: bool,
        tcp_console: Option<String>,
    ) -> PyResult<Self> {
        let mut parsed_mounts = Vec::new();
        if let Some(specs) = mounts {
            for spec in specs {
                parsed_mounts.push(MountSpec::parse(&spec).map_err(to_py_err)?);
            }
        }

        let net_cfg = build_net_config(
            net,
            allow_lan,
            allow_hosts,
            port_forwards,
            vmi_tls,
            tls_keylog,
            mitm_tls,
            mitm_insecure_upstream,
            sinkhole,
            ask_net,
        )?;
        let monitor_cfg = build_monitor_config(
            audit,
            audit_file,
            on_audit,
            ask_net,
            ask_fs_write,
            ask_sensitive_read,
            freeze_on_ask,
            on_approval,
        )?;

        let distro = match distro {
            None | Some("none") | Some("") => None,
            Some(d) => Some(d.to_string()),
        };

        let cfg = VmConfig {
            memory_mib,
            cpus,
            distro,
            distro_file: distro_file.map(PathBuf::from),
            image,
            bundle_file: bundle_file.map(PathBuf::from),
            cache_dir: cache_dir.map(PathBuf::from),
            unkernel_version: unkernel_version
                .unwrap_or_else(|| DEFAULT_UNKERNEL_VERSION.to_string()),
            offline,
            rebuild_cache,
            no_disk_cache,
            jit,
            mounts: parsed_mounts,
            data_disk: data_disk.map(PathBuf::from),
            data_disk_ro,
            data_disk_snapshot,
            data_disk_snapshot_state: None,
            workspace_snapshots: Vec::new(),
            net: net_cfg,
            switch: None,
            net_device: None,
            monitor: monitor_cfg,
            vm_timeout: vm_timeout_ms.map(Duration::from_millis),
            time_warp,
            sandbox,
            require_sandbox,
            forward_console,
            tcp_console,
        };

        let vm = py.detach(move || RsVm::boot(cfg)).map_err(to_py_err)?;
        Ok(Self {
            inner: Mutex::new(Some(Arc::new(vm))),
        })
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) {
        self.shutdown(py);
    }

    /// Execute a command `[program, *args]` inside the guest VM.
    #[pyo3(signature = (cmd, *, cwd=None, user=None, env=None, stdin=None, timeout_ms=30_000))]
    #[allow(clippy::too_many_arguments)]
    fn exec(
        &self,
        py: Python<'_>,
        cmd: Vec<String>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<BTreeMap<String, String>>,
        stdin: Option<Vec<u8>>,
        timeout_ms: Option<u64>,
    ) -> PyResult<PyExecResult> {
        if cmd.is_empty() {
            return Err(PyValueError::new_err(
                "cmd must be a non-empty list of strings",
            ));
        }
        let mut opts = ExecOptions::new(&cmd[0], &cmd[1..]);
        opts.cwd = cwd;
        opts.user = user;
        if let Some(e) = env {
            opts.env = e;
        }
        opts.stdin = stdin;
        opts.timeout_ms = timeout_ms;

        let res = py.detach(|| self.with_vm(|vm| vm.exec(&opts).map_err(to_py_err)))?;
        Ok(PyExecResult { inner: res })
    }

    /// Convenience helper to execute a shell command via `sh -c <command>`.
    #[pyo3(signature = (command, *, cwd=None, user=None, env=None, stdin=None, timeout_ms=30_000))]
    #[allow(clippy::too_many_arguments)]
    fn shell(
        &self,
        py: Python<'_>,
        command: String,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<BTreeMap<String, String>>,
        stdin: Option<Vec<u8>>,
        timeout_ms: Option<u64>,
    ) -> PyResult<PyExecResult> {
        self.exec(
            py,
            vec!["sh".to_string(), "-c".to_string(), command],
            cwd,
            user,
            env,
            stdin,
            timeout_ms,
        )
    }

    /// Mount a host directory into the running guest via 9P.
    #[pyo3(signature = (host_path, guest_path, *, read_only=false))]
    fn mount(
        &self,
        py: Python<'_>,
        host_path: String,
        guest_path: String,
        read_only: bool,
    ) -> PyResult<()> {
        let hp = PathBuf::from(host_path);
        py.detach(|| self.with_vm(|vm| vm.mount(&hp, &guest_path, read_only).map_err(to_py_err)))
    }

    /// Mount a host directory into the running guest with Copy-on-Write isolation.
    fn mount_cow(&self, py: Python<'_>, host_path: String, guest_path: String) -> PyResult<()> {
        let hp = PathBuf::from(host_path);
        py.detach(|| self.with_vm(|vm| vm.mount_cow(&hp, &guest_path).map_err(to_py_err)))
    }

    /// Capture a forkable in-memory snapshot of the VM's ext4 disk overlay and `:cow` workspaces.
    fn snapshot(&self, py: Python<'_>) -> PyResult<PyVmSnapshot> {
        let snap = py.detach(|| self.with_vm(|vm| vm.snapshot().map_err(to_py_err)))?;
        Ok(PyVmSnapshot { inner: snap })
    }

    /// Capture a full live-RAM kernel checkpoint (`wasm_snapshot_point`) preserving `/tmp`,
    /// `tmpfs`, installed packages in RAM, and running processes for fast `kw_resume` restore.
    fn ram_snapshot(&self, py: Python<'_>) -> PyResult<PyRamSnapshot> {
        let snap = py.detach(|| self.with_vm(|vm| vm.ram_snapshot().map_err(to_py_err)))?;
        Ok(PyRamSnapshot { inner: snap })
    }

    /// Fork this running VM into an independent live clone via `ram_snapshot()` + `kw_resume`.
    ///
    /// Both the parent and returned child continue running independently with identical guest RAM,
    /// `/tmp` / `tmpfs` state, running processes, and freshly reseeded guest kernel RNG (~40 ms).
    #[pyo3(signature = (*, mounts=None, net=None, allow_lan=None, allow_hosts=None, sinkhole=None, offline=None, vm_timeout_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn fork(
        &self,
        py: Python<'_>,
        mounts: Option<Vec<String>>,
        net: Option<bool>,
        allow_lan: Option<bool>,
        allow_hosts: Option<Vec<String>>,
        sinkhole: Option<bool>,
        offline: Option<bool>,
        vm_timeout_ms: Option<u64>,
    ) -> PyResult<PyVm> {
        let opts = build_py_restore_options(
            mounts,
            net,
            allow_lan,
            allow_hosts,
            sinkhole,
            offline,
            vm_timeout_ms,
        )?;
        let child =
            py.detach(|| self.with_vm(|vm| vm.fork_with_options(opts).map_err(to_py_err)))?;
        Ok(PyVm {
            inner: Mutex::new(Some(Arc::new(child))),
        })
    }

    /// Connect directly to a guest loopback TCP port (`127.0.0.1:port`) through `kwtty` over
    /// `vsock` — works even when the VM is completely air-gapped (`net=False`).
    #[pyo3(signature = (port, *, timeout_ms=5000))]
    fn connect_tcp(&self, py: Python<'_>, port: u16, timeout_ms: u64) -> PyResult<PyVsockStream> {
        let stream = py.detach(|| {
            self.with_vm(|vm| {
                vm.connect_guest_tcp(port, Duration::from_millis(timeout_ms))
                    .map_err(to_py_err)
            })
        })?;
        Ok(PyVsockStream {
            inner: Mutex::new(Some(Arc::new(stream))),
        })
    }

    /// Open a raw host→guest `vsock` stream to `port` (CID 3).
    #[pyo3(signature = (port, *, timeout_ms=5000))]
    fn vsock_connect(&self, py: Python<'_>, port: u32, timeout_ms: u64) -> PyResult<PyVsockStream> {
        let stream = py.detach(|| {
            self.with_vm(|vm| {
                vm.vsock_connect(port, Duration::from_millis(timeout_ms))
                    .map_err(to_py_err)
            })
        })?;
        Ok(PyVsockStream {
            inner: Mutex::new(Some(Arc::new(stream))),
        })
    }

    /// Inspect staged changes on a `:cow` mounted workspace.
    fn workspace_diff(&self, guest_path: &str) -> PyResult<PyWorkspaceDiff> {
        self.with_vm(|vm| {
            let d = vm.workspace_diff(guest_path).map_err(to_py_err)?;
            Ok(PyWorkspaceDiff { inner: d })
        })
    }

    /// Return a unified diff patch (`--- a/...`, `+++ b/...`, `@@ ... @@`) for staged text edits
    /// on a `:cow` mounted workspace.
    fn workspace_diff_unified(&self, guest_path: &str) -> PyResult<String> {
        self.with_vm(|vm| vm.workspace_diff_unified(guest_path).map_err(to_py_err))
    }

    /// Inspect staged changes across all `:cow` mounted workspaces.
    fn diff_all_workspaces(&self) -> PyResult<Vec<PyWorkspaceDiff>> {
        self.with_vm(|vm| {
            Ok(vm
                .diff_all_workspaces()
                .into_iter()
                .map(|inner| PyWorkspaceDiff { inner })
                .collect())
        })
    }

    /// Read a staged file from a `:cow` workspace without committing it to the host.
    fn read_workspace_file<'py>(
        &self,
        py: Python<'py>,
        guest_path: &str,
        rel_path: &str,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let data = self.with_vm(|vm| {
            vm.read_workspace_file(guest_path, rel_path)
                .map_err(to_py_err)
        })?;
        Ok(data.map(|b| PyBytes::new(py, &b)))
    }

    /// Commit all staged `:cow` changes back to the host directory.
    fn commit_workspace(&self, py: Python<'_>, guest_path: String) -> PyResult<PyWorkspaceDiff> {
        let d =
            py.detach(|| self.with_vm(|vm| vm.commit_workspace(&guest_path).map_err(to_py_err)))?;
        Ok(PyWorkspaceDiff { inner: d })
    }

    /// Discard all staged `:cow` changes on a workspace.
    fn discard_workspace(&self, py: Python<'_>, guest_path: String) -> PyResult<()> {
        py.detach(|| self.with_vm(|vm| vm.discard_workspace(&guest_path).map_err(to_py_err)))
    }

    /// Return all active guest Linux processes tracked via Level-3 SharedMemory VMI.
    fn active_processes(&self) -> PyResult<Vec<PyProcInfo>> {
        self.with_vm(|vm| {
            Ok(vm
                .active_processes()
                .into_iter()
                .map(|inner| PyProcInfo { inner })
                .collect())
        })
    }

    /// Return the currently scheduled guest Linux process via VMI.
    fn current_process(&self) -> PyResult<Option<PyProcInfo>> {
        self.with_vm(|vm| Ok(vm.current_process().map(|inner| PyProcInfo { inner })))
    }

    /// Freeze the entire guest Linux VM and its monotonic clock.
    fn pause(&self) -> PyResult<bool> {
        self.with_vm(|vm| Ok(vm.pause()))
    }

    /// Resume a paused guest VM, returning total paused milliseconds if it was paused.
    fn resume(&self) -> PyResult<Option<u64>> {
        self.with_vm(|vm| Ok(vm.resume()))
    }

    #[getter]
    fn is_paused(&self) -> PyResult<bool> {
        self.with_vm(|vm| Ok(vm.is_paused()))
    }

    /// Return any pending approval requests as dicts (for async/manual Freeze-on-Ask control).
    fn pending_approvals(&self, py: Python<'_>) -> PyResult<Vec<Py<PyAny>>> {
        let reqs = self.with_vm(|vm| Ok(vm.pending_approvals()))?;
        let mut out = Vec::with_capacity(reqs.len());
        for r in reqs {
            let s = serde_json::to_string(&r).map_err(to_py_err)?;
            out.push(json_str_to_py(py, &s)?);
        }
        Ok(out)
    }

    /// Resolve a pending approval request (`"allow_once"`, `"allow_always"`, `"deny_once"`, `"deny_always"`).
    fn resolve_approval(&self, approval_id: u64, decision: &str) -> PyResult<bool> {
        let dec = parse_decision(decision)?;
        self.with_vm(|vm| Ok(vm.resolve_approval(approval_id, dec)))
    }

    #[getter]
    fn timings(&self) -> PyResult<PyBootTimings> {
        self.with_vm(|vm| {
            Ok(PyBootTimings {
                inner: vm.timings(),
            })
        })
    }

    #[getter]
    fn mitm_ca_pem(&self) -> PyResult<Option<String>> {
        self.with_vm(|vm| Ok(vm.mitm_ca_pem().map(str::to_string)))
    }

    #[getter]
    fn timed_out(&self) -> PyResult<bool> {
        self.with_vm(|vm| Ok(vm.timed_out()))
    }

    /// Cleanly shut down the guest VM and release all resources.
    fn shutdown(&self, py: Python<'_>) {
        let vm = self.inner.lock().unwrap().take();
        if let Some(vm) = vm {
            py.detach(move || {
                vm.shutdown();
            });
        }
    }
}

/// Return the default local cache directory for `unkernel.wasm`, `.cwasm`, and distro images.
#[pyfunction]
fn default_cache_dir() -> String {
    rs_default_cache_dir().to_string_lossy().into_owned()
}

/// Run the Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
#[pyfunction]
#[pyo3(signature = (
    *,
    memory_mib=128,
    cpus=1,
    distro="alpine",
    distro_file=None,
    bundle_file=None,
    cache_dir=None,
    unkernel_version=None,
    offline=false,
    no_disk_cache=false,
    jit=true,
    mounts=None,
    data_disk=None,
    data_disk_ro=false,
    data_disk_snapshot=false,
    net=false,
    allow_lan=false,
    allow_hosts=None,
    port_forwards=None,
    vmi_tls=false,
    tls_keylog=None,
    mitm_tls=false,
    mitm_insecure_upstream=false,
    sandbox=false,
    require_sandbox=false,
    snapshot_dir=None,
))]
#[allow(clippy::too_many_arguments)]
fn run_mcp_stdio(
    py: Python<'_>,
    memory_mib: u32,
    cpus: u32,
    distro: Option<&str>,
    distro_file: Option<String>,
    bundle_file: Option<String>,
    cache_dir: Option<String>,
    unkernel_version: Option<String>,
    offline: bool,
    no_disk_cache: bool,
    jit: bool,
    mounts: Option<Vec<String>>,
    data_disk: Option<String>,
    data_disk_ro: bool,
    data_disk_snapshot: bool,
    net: bool,
    allow_lan: bool,
    allow_hosts: Option<Vec<String>>,
    port_forwards: Option<Vec<String>>,
    vmi_tls: bool,
    tls_keylog: Option<String>,
    mitm_tls: bool,
    mitm_insecure_upstream: bool,
    sandbox: bool,
    require_sandbox: bool,
    snapshot_dir: Option<PathBuf>,
) -> PyResult<()> {
    let mut parsed_mounts = Vec::new();
    if let Some(specs) = mounts {
        for spec in specs {
            parsed_mounts.push(MountSpec::parse(&spec).map_err(to_py_err)?);
        }
    }
    let net_cfg = build_net_config(
        net,
        allow_lan,
        allow_hosts,
        port_forwards,
        vmi_tls,
        tls_keylog,
        mitm_tls,
        mitm_insecure_upstream,
        false,
        false,
    )?;
    let distro = match distro {
        None | Some("none") | Some("") => None,
        Some(d) => Some(d.to_string()),
    };
    let cfg = VmConfig {
        memory_mib,
        cpus,
        distro,
        distro_file: distro_file.map(PathBuf::from),
        image: None,
        bundle_file: bundle_file.map(PathBuf::from),
        cache_dir: cache_dir.map(PathBuf::from),
        unkernel_version: unkernel_version.unwrap_or_else(|| DEFAULT_UNKERNEL_VERSION.to_string()),
        offline,
        rebuild_cache: false,
        no_disk_cache,
        jit,
        mounts: parsed_mounts,
        data_disk: data_disk.map(PathBuf::from),
        data_disk_ro,
        data_disk_snapshot,
        data_disk_snapshot_state: None,
        workspace_snapshots: Vec::new(),
        net: net_cfg,
        switch: None,
        net_device: None,
        monitor: MonitorConfig::default(),
        vm_timeout: None,
        time_warp: false,
        sandbox,
        require_sandbox,
        forward_console: false,
        tcp_console: None,
    };
    py.detach(move || unkernel_rs::mcp::run_mcp_stdio_in(cfg, snapshot_dir))
        .map_err(to_py_err)
}

/// Live-RAM kernel checkpoint captured via `wasm_snapshot_point` and restored via `kw_resume`.
#[pyclass(name = "RamSnapshot", from_py_object)]
#[derive(Clone)]
pub struct PyRamSnapshot {
    inner: RsRamSnapshot,
}

#[pymethods]
impl PyRamSnapshot {
    #[getter]
    fn memory_bytes(&self) -> usize {
        self.inner.memory_bytes
    }

    #[getter]
    fn saved_bytes(&self) -> usize {
        self.inner.saved_bytes()
    }

    #[getter]
    fn cpus(&self) -> u32 {
        self.inner.cpus()
    }

    #[getter]
    fn kernel_fingerprint(&self) -> Option<String> {
        self.inner.kernel_fingerprint().map(str::to_string)
    }

    fn save(&self, py: Python<'_>, path: String) -> PyResult<()> {
        let snap = self.inner.clone();
        py.detach(move || snap.save(path)).map_err(to_py_err)
    }

    /// Save this live-RAM checkpoint in upstream `pithings/unkernel`'s `KWSNAP1` format
    /// (directly interoperable with Node `unkernel` and `wasmkernel`).
    fn save_kwsnap(&self, py: Python<'_>, path: String) -> PyResult<()> {
        let snap = self.inner.clone();
        py.detach(move || snap.save_kwsnap(path)).map_err(to_py_err)
    }

    #[staticmethod]
    #[pyo3(signature = (path, *, bundle_file=None, distro_file=None, kernel_version=None, cpus=16, memory_mib=2048))]
    fn load(
        py: Python<'_>,
        path: String,
        bundle_file: Option<PathBuf>,
        distro_file: Option<PathBuf>,
        kernel_version: Option<String>,
        cpus: u32,
        memory_mib: u32,
    ) -> PyResult<Self> {
        let mut local = VmConfig {
            bundle_file,
            distro_file,
            cpus,
            memory_mib,
            offline: true,
            ..VmConfig::default()
        };
        if let Some(version) = kernel_version {
            local.unkernel_version = version;
        }
        let inner = py
            .detach(move || RsRamSnapshot::load_with_config(path, &local))
            .map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Restore a live Linux VM from this RAM checkpoint via `kw_resume` (skips kernel boot).
    ///
    /// Optional keyword arguments override host-side mounts, networking, sinkhole, offline mode,
    /// or hard VM timeout on the restored VM.
    #[pyo3(signature = (*, mounts=None, net=None, allow_lan=None, allow_hosts=None, sinkhole=None, offline=None, vm_timeout_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn restore(
        &self,
        py: Python<'_>,
        mounts: Option<Vec<String>>,
        net: Option<bool>,
        allow_lan: Option<bool>,
        allow_hosts: Option<Vec<String>>,
        sinkhole: Option<bool>,
        offline: Option<bool>,
        vm_timeout_ms: Option<u64>,
    ) -> PyResult<PyVm> {
        let opts = build_py_restore_options(
            mounts,
            net,
            allow_lan,
            allow_hosts,
            sinkhole,
            offline,
            vm_timeout_ms,
        )?;
        let snap = self.inner.clone();
        let vm = py
            .detach(move || snap.restore_with_options(opts))
            .map_err(to_py_err)?;
        Ok(PyVm {
            inner: Mutex::new(Some(Arc::new(vm))),
        })
    }

    /// Deterministically diff this snapshot against a later `RamSnapshot` offline.
    fn diff(&self, py: Python<'_>, after: &PyRamSnapshot) -> PyResult<Py<PyAny>> {
        let before_snap = self.inner.clone();
        let after_snap = after.inner.clone();
        let json = py.detach(move || {
            let report = rs_diff_ram_snapshots(&before_snap, &after_snap).map_err(to_py_err)?;
            serde_json::to_string(&report).map_err(to_py_err)
        })?;
        json_str_to_py(py, &json)
    }

    fn __repr__(&self) -> String {
        format!(
            "RamSnapshot(memory_bytes={}, saved_bytes={})",
            self.inner.memory_bytes,
            self.inner.saved_bytes()
        )
    }
}

/// Load two `.ukram` live-RAM snapshots from disk and return their structured diff report dict.
#[pyfunction]
fn diff_ram_files(py: Python<'_>, path_a: PathBuf, path_b: PathBuf) -> PyResult<Py<PyAny>> {
    let json = py.detach(move || {
        let report = rs_diff_ram_files(&path_a, &path_b).map_err(to_py_err)?;
        serde_json::to_string(&report).map_err(to_py_err)
    })?;
    json_str_to_py(py, &json)
}

/// Disk-backed bounded live-RAM timeline recorder for forensic time-travel & offline RAM diffing.
#[pyclass(name = "TimelineRecorder")]
pub struct PyTimelineRecorder {
    inner: Mutex<RsTimelineRecorder>,
}

#[pymethods]
impl PyTimelineRecorder {
    #[new]
    #[pyo3(signature = (dir, *, max_steps=10, max_bytes=67_108_864, max_metadata_entries=500))]
    fn new(
        dir: PathBuf,
        max_steps: usize,
        max_bytes: u64,
        max_metadata_entries: usize,
    ) -> PyResult<Self> {
        let mut cfg = RsTimelineConfig::new(dir);
        cfg.max_steps = max_steps;
        cfg.max_bytes = max_bytes;
        cfg.max_metadata_entries = max_metadata_entries;
        let rec = RsTimelineRecorder::open(cfg).map_err(to_py_err)?;
        Ok(Self {
            inner: Mutex::new(rec),
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        vm,
        *,
        kind="manual",
        label="",
        cmd=None,
        exit_code=None,
        duration_ms=0,
        stdout="",
        stderr="",
        capture_ram=true,
    ))]
    fn record_step(
        &self,
        py: Python<'_>,
        vm: &PyVm,
        kind: &str,
        label: &str,
        cmd: Option<String>,
        exit_code: Option<i32>,
        duration_ms: u64,
        stdout: &str,
        stderr: &str,
        capture_ram: bool,
    ) -> PyResult<Py<PyAny>> {
        let vm_arc = vm
            .inner
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or_else(|| PyRuntimeError::new_err("VM has been shut down"))?;
        let meta = RsStepMeta {
            kind: kind.to_string(),
            label: label.to_string(),
            cmd,
            exit_code,
            signal: None,
            duration_ms,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            capture_ram,
        };
        let json = py.detach(move || {
            let mut rec = self.inner.lock().unwrap();
            let st = rec.record_step(&vm_arc, meta).map_err(to_py_err)?;
            serde_json::to_string(&st).map_err(to_py_err)
        })?;
        json_str_to_py(py, &json)
    }

    fn record_rewind(
        &self,
        py: Python<'_>,
        target_step: u64,
        restore_ms: u64,
    ) -> PyResult<Py<PyAny>> {
        let json = {
            let mut rec = self.inner.lock().unwrap();
            let st = rec
                .record_rewind(target_step, restore_ms)
                .map_err(to_py_err)?;
            serde_json::to_string(&st).map_err(to_py_err)?
        };
        json_str_to_py(py, &json)
    }

    fn steps(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let json = {
            let rec = self.inner.lock().unwrap();
            serde_json::to_string(rec.steps()).map_err(to_py_err)?
        };
        json_str_to_py(py, &json)
    }

    fn get_step(&self, py: Python<'_>, step: u64) -> PyResult<Option<Py<PyAny>>> {
        let json = {
            let rec = self.inner.lock().unwrap();
            match rec.get_step(step) {
                Some(st) => Some(serde_json::to_string(st).map_err(to_py_err)?),
                None => None,
            }
        };
        match json {
            Some(s) => Ok(Some(json_str_to_py(py, &s)?)),
            None => Ok(None),
        }
    }

    fn stats(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let json = {
            let rec = self.inner.lock().unwrap();
            serde_json::to_string(&rec.stats()).map_err(to_py_err)?
        };
        json_str_to_py(py, &json)
    }

    fn ram_snapshot_path(&self, step: u64) -> PyResult<String> {
        let rec = self.inner.lock().unwrap();
        let p = rec.ram_snapshot_path(step).map_err(to_py_err)?;
        Ok(p.to_string_lossy().into_owned())
    }

    #[pyo3(signature = (keep_newest=0))]
    fn prune(&self, keep_newest: usize) -> PyResult<(usize, u64)> {
        let mut rec = self.inner.lock().unwrap();
        rec.prune_all_blobs(keep_newest).map_err(to_py_err)
    }

    fn diff_ram(&self, py: Python<'_>, step_a: u64, step_b: u64) -> PyResult<Py<PyAny>> {
        let (path_a, path_b) = {
            let rec = self.inner.lock().unwrap();
            let pa = rec.ram_snapshot_path(step_a).map_err(to_py_err)?;
            let pb = rec.ram_snapshot_path(step_b).map_err(to_py_err)?;
            (pa, pb)
        };
        let json = py.detach(move || {
            let report = rs_diff_ram_files(&path_a, &path_b).map_err(to_py_err)?;
            serde_json::to_string(&report).map_err(to_py_err)
        })?;
        json_str_to_py(py, &json)
    }
}

/// Bidirectional host↔guest `vsock` (or network-less `kwtty` TCP) byte stream.
#[pyclass(name = "VsockStream")]
pub struct PyVsockStream {
    inner: Mutex<Option<Arc<RsVsockStream>>>,
}

impl PyVsockStream {
    fn stream(&self) -> PyResult<Arc<RsVsockStream>> {
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or_else(|| PyRuntimeError::new_err("VsockStream is closed"))
    }
}

#[pymethods]
impl PyVsockStream {
    #[pyo3(signature = (max_bytes=4096, *, timeout_ms=None))]
    fn read<'py>(
        &self,
        py: Python<'py>,
        max_bytes: usize,
        timeout_ms: Option<u64>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let dl = deadline_from_ms(timeout_ms)?;
        let cap = max_bytes.clamp(1, MAX_VSOCK_READ_BYTES);
        let stream = self.stream()?;
        let data = py.detach(move || {
            let mut buf = vec![0u8; cap];
            let n = stream.read_deadline(&mut buf, dl).map_err(to_py_err)?;
            buf.truncate(n);
            Ok::<Vec<u8>, PyErr>(buf)
        })?;
        Ok(PyBytes::new(py, &data))
    }

    #[pyo3(signature = (data, *, timeout_ms=None))]
    fn write(&self, py: Python<'_>, data: &[u8], timeout_ms: Option<u64>) -> PyResult<usize> {
        let dl = deadline_from_ms(timeout_ms)?;
        let stream = self.stream()?;
        let owned = data.to_vec();
        let len = owned.len();
        py.detach(move || stream.write_all_deadline(&owned, dl).map_err(to_py_err))?;
        Ok(len)
    }

    fn shutdown_write(&self) {
        let stream = self.inner.lock().unwrap().as_ref().cloned();
        if let Some(s) = stream {
            s.shutdown_write();
        }
    }

    fn close(&self, py: Python<'_>) {
        let stream = self.inner.lock().unwrap().take();
        if let Some(s) = stream {
            py.detach(move || s.close());
        }
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) {
        self.close(py);
    }
}

#[pymodule(gil_used = true)]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DEFAULT_UNKERNEL_VERSION", DEFAULT_UNKERNEL_VERSION)?;
    m.add_function(wrap_pyfunction!(default_cache_dir, m)?)?;
    m.add_function(wrap_pyfunction!(run_mcp_stdio, m)?)?;
    m.add_function(wrap_pyfunction!(diff_ram_files, m)?)?;
    m.add_class::<PyVm>()?;
    m.add_class::<PyVmPool>()?;
    m.add_class::<PyVmSnapshot>()?;
    m.add_class::<PyRamSnapshot>()?;
    m.add_class::<PyTimelineRecorder>()?;
    m.add_class::<PyVsockStream>()?;
    m.add_class::<PyExecResult>()?;
    m.add_class::<PyWorkspaceDiff>()?;
    m.add_class::<PyProcInfo>()?;
    m.add_class::<PyBootTimings>()?;
    Ok(())
}
