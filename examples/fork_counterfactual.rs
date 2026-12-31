//! Counterfactual branching with `Vm::fork()` (~40 ms live-RAM clones).
//!
//! Run with:
//! ```bash
//! cargo run --release --example fork_counterfactual
//! ```
//!
//! Prepares shared state inside a base air-gapped VM, forks two independent live clones,
//! applies competing mutations in each branch, and verifies neither branch leaks into the
//! other or into the parent VM.

use std::time::Instant;
use unkernel_rs::{ExecOptions, Vm, VmConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = Vm::boot(VmConfig::default())?;
    base.exec(&ExecOptions::shell(
        "echo 'shared-seed=100' > /tmp/state.txt",
    ))?;

    let t0 = Instant::now();
    let branch_a = base.fork()?;
    let fork_a_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let branch_b = base.fork()?;
    let fork_b_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let out_a = branch_a.exec(&ExecOptions::shell(
        "echo 'candidate=A' >> /tmp/state.txt && cat /tmp/state.txt",
    ))?;
    let out_b = branch_b.exec(&ExecOptions::shell(
        "echo 'candidate=B' >> /tmp/state.txt && cat /tmp/state.txt",
    ))?;
    let out_base = base.exec(&ExecOptions::shell("cat /tmp/state.txt"))?;

    println!(
        "Branch A (forked in {fork_a_ms:.1} ms):\n{}",
        out_a.stdout_lossy()
    );
    println!(
        "Branch B (forked in {fork_b_ms:.1} ms):\n{}",
        out_b.stdout_lossy()
    );
    println!("Parent VM (untouched):\n{}", out_base.stdout_lossy());

    assert!(!out_base.stdout_lossy().contains("candidate="));
    assert!(!out_a.stdout_lossy().contains("candidate=B"));
    assert!(!out_b.stdout_lossy().contains("candidate=A"));

    branch_a.shutdown();
    branch_b.shutdown();
    base.shutdown();
    Ok(())
}
