//! Interactive Freeze-on-Ask approval policy + host-side audit stream.
//!
//! Run with:
//! ```bash
//! cargo run --release --example freeze_on_ask
//! ```
//!
//! When `freeze_on_ask` is enabled, the host halts the guest Linux kernel and its
//! monotonic clock mid-syscall whenever a gated write occurs on `/work`, invokes your
//! `approval_callback`, and only resumes execution once a decision is returned.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use unkernel_rs::{
    ApprovalDecision, ApprovalRequest, AuditEvent, ExecOptions, MonitorConfig, MountSpec, Vm,
    VmConfig,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_dir = tempfile::tempdir()?;
    fs::write(host_dir.path().join("readme.txt"), "approved-only zone\n")?;

    let audit_count = Arc::new(AtomicUsize::new(0));
    let audit_counter = audit_count.clone();

    let monitor = MonitorConfig {
        audit_enabled: true,
        audit_callback: Some(Arc::new(move |ev: AuditEvent| {
            audit_counter.fetch_add(1, Ordering::Relaxed);
            if let Ok(line) = serde_json::to_string(&ev) {
                println!("[audit] {line}");
            }
        })),
        ask_fs_write: true,
        freeze_on_ask: true,
        approval_callback: Some(Arc::new(|req: &ApprovalRequest| -> ApprovalDecision {
            let proc_name = req
                .proc
                .as_ref()
                .map(|p| format!("{} (pid {})", p.comm, p.pid))
                .unwrap_or_else(|| "guest".to_string());
            if req.target.ends_with(".blocked") {
                println!(
                    "[freeze-on-ask] DENY  {:?} on {} by {proc_name}",
                    req.kind, req.target
                );
                ApprovalDecision::DenyOnce
            } else {
                println!(
                    "[freeze-on-ask] ALLOW {:?} on {} by {proc_name}",
                    req.kind, req.target
                );
                ApprovalDecision::AllowOnce
            }
        })),
        ..MonitorConfig::default()
    };

    let mount = MountSpec::parse(&format!("{}:/work:cow", host_dir.path().display()))?;
    let vm = Vm::boot(VmConfig {
        mounts: vec![mount],
        monitor,
        ..VmConfig::default()
    })?;

    let ok = vm.exec(&ExecOptions::shell("echo safe > /work/ok.txt"))?;
    println!("Write ok.txt      -> exit={:?}", ok.exit_code);

    let denied = vm.exec(&ExecOptions::shell(
        "echo nope > /work/secret.blocked 2>&1 || true",
    ))?;
    println!(
        "Write .blocked    -> stderr/out={}",
        denied.stdout_lossy().trim()
    );

    let diff = vm.workspace_diff("/work")?;
    println!(
        "Created in :cow   -> {:?} (total audit events: {})",
        diff.created,
        audit_count.load(Ordering::Relaxed)
    );

    vm.shutdown();
    Ok(())
}
