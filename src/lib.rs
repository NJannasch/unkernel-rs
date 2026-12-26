//! Native Rust + `wasmtime` host library for [`pithings/unkernel`](https://github.com/pithings/unkernel)
//! — boot an unmodified Linux 7.x Wasm kernel and `aarch64` Alpine/Debian rootfs with zero
//! Node.js, zero V8, zero JSPI, and zero `/dev/kvm`.

pub mod cache;
pub mod disk;
pub mod fs9p;
pub mod host;
pub mod jit;
mod kernel_wait;
pub mod kwpatch;
mod kwsnap;
pub mod kwtty;
mod limits;
pub mod mcp;
pub mod monitor;
pub mod net;
pub mod oci;
pub mod ram_diff;
pub mod sandbox;
mod snapshot;
pub mod switch;
pub mod timeline;
pub mod tls_inspect;
pub mod vmi;
pub mod vsock;

pub use cache::{
    DEFAULT_ALPINE_SHA256, DEFAULT_BUNDLE_SHA256, DEFAULT_DEBIAN_SHA256, DEFAULT_SMP_SHA256,
    DEFAULT_UNKERNEL_VERSION, default_cache_dir,
};
pub use disk::DiskSnapshot;
pub use fs9p::{WorkspaceDiff, WorkspaceSnapshot};
pub use host::{
    BootTimings, MountSpec, RamSnapshot, RestoreOptions, Vm, VmConfig, VmPool, VmSnapshot,
};
pub use jit::JitStats;
pub use kwtty::{ExecOptions, ExecResult};
pub use mcp::{run_mcp_stdio, run_mcp_with_io};
pub use monitor::{
    ApprovalCallback, ApprovalDecision, ApprovalKind, ApprovalRequest, AuditCallback, AuditEvent,
    Monitor, MonitorConfig, PauseController, is_sensitive_path, open_audit_file,
    terminal_approval_callback,
};
pub use net::{
    NetConfig, NetDevice, NetDeviceFactory, PortForward, SecretBinding, parse_secret_spec,
};
pub use ram_diff::{
    DirtyArtifact, RamDiffReport, RamPageStats, diff_ram_files, diff_ram_snapshots,
};
pub use sandbox::{SandboxPathGrant, SandboxStatus, peak_rss_mib};
pub use switch::{MacTableEntry, SwitchAttachment, SwitchPort, SwitchPortStats, VirtualSwitch};
pub use timeline::{StepMeta, TimelineConfig, TimelineRecorder, TimelineStats, TimelineStep};
pub use tls_inspect::{MitmCa, VmiTlsContext};
pub use vmi::{ProcInfo, TaskStructOffsets, VmiTracker};
pub use vsock::{VsockListener, VsockStream};
