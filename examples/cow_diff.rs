//! Draft-mode `:cow` 9P workspace overlay with unified diff preview and explicit commit.
//!
//! Run with:
//! ```bash
//! cargo run --release --example cow_diff
//! ```
//!
//! The VM boots air-gapped (`NetConfig::default()`), mounts a temporary host directory
//! at `/work:cow`, lets the guest mutate files inside the overlay without touching the host,
//! prints a unified diff, and only writes changes to disk when `commit_workspace` is called.

use std::fs;
use unkernel_rs::{ExecOptions, MountSpec, Vm, VmConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_dir = tempfile::tempdir()?;
    let greeting = host_dir.path().join("hello.txt");
    fs::write(&greeting, "line 1: from host\n")?;

    let mount = MountSpec::parse(&format!("{}:/work:cow", host_dir.path().display()))?;
    let vm = Vm::boot(VmConfig {
        mounts: vec![mount],
        ..VmConfig::default()
    })?;

    // Guest edits /work inside an in-memory copy-on-write overlay.
    let res = vm.exec(&ExecOptions::shell(
        "echo 'line 2: staged by sandbox' >> /work/hello.txt && echo 'new file' > /work/draft.md",
    ))?;
    assert_eq!(res.exit_code, Some(0));

    // Host files are still completely untouched before commit.
    assert!(!host_dir.path().join("draft.md").exists());
    assert_eq!(fs::read_to_string(&greeting)?, "line 1: from host\n");

    let diff = vm.workspace_diff("/work")?;
    let patch = vm.workspace_diff_unified("/work")?;
    println!(
        "Staged changes: +{} created, ~{} modified, -{} deleted\n{patch}",
        diff.created.len(),
        diff.modified.len(),
        diff.deleted.len(),
    );

    // Explicitly commit (or call `vm.discard_workspace("/work")` to throw everything away).
    vm.commit_workspace("/work")?;
    assert!(host_dir.path().join("draft.md").is_file());
    println!(
        "Committed to host. {} now contains:\n{}",
        greeting.display(),
        fs::read_to_string(&greeting)?
    );

    vm.shutdown();
    Ok(())
}
