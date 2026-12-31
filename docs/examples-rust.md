# Rust Examples (`cargo add unkernel-rs`)

Embeddable Rust API examples covering basic execution, `:cow` workspaces, live `fork()`, `VmPool`, and Freeze-on-Ask policies.

## 1. Basic Air-Gapped Command Execution

```rust
use unkernel_rs::{ExecOptions, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    let vm = Vm::boot(VmConfig::default())?;

    // Shell command
    let res = vm.exec(&ExecOptions::shell("uname -a"))?;
    println!("exit={:?}\n{}", res.exit_code, res.stdout_lossy());

    // Direct argv execution with env & cwd
    let mut opts = ExecOptions::new("sh", ["-c", "echo $GREETING && pwd"]);
    opts.env.insert("GREETING".into(), "hello from rust".into());
    opts.cwd = Some("/tmp".into());
    let res2 = vm.exec(&opts)?;
    println!("{}", res2.stdout_lossy());
    Ok(())
}
```

## 2. Draft-Mode (`:cow`) Mount, Unified Diff & Live `fork()`

```rust
use unkernel_rs::{ExecOptions, MountSpec, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    let mut cfg = VmConfig::default();
    cfg.mounts.push(MountSpec::parse("./repo:/work:cow")?);
    let vm = Vm::boot(cfg)?;

    vm.exec(&ExecOptions::shell("echo ready > /work/setup.txt"))?;

    // Inspect staged edits as unified diff hunks without touching ./repo
    println!("{}", vm.workspace_diff_unified("/work")?);

    // Clone the live running VM in ~40 ms (freshly reseeded guest RNG)
    let branch = vm.fork()?;
    println!(
        "{}",
        branch.exec(&ExecOptions::shell("cat /work/setup.txt"))?.stdout_lossy()
    );

    // Save portable KWSNAP1 live-RAM checkpoint (readable on desktop & Android)
    vm.ram_snapshot()?.save_kwsnap("warm.kwsnap")?;

    // Commit staged :cow changes back to ./repo
    vm.commit_workspace("/work")?;
    Ok(())
}
```

## 3. Freeze-on-Ask Policy, SharedMemory VMI & Sub-ms `VmPool`

```rust
use std::sync::Arc;
use unkernel_rs::{
    ApprovalDecision, ExecOptions, MonitorConfig, MountSpec, NetConfig, Vm, VmConfig,
};

fn main() -> wasmtime::Result<()> {
    let mut cfg = VmConfig::default();
    cfg.mounts.push(MountSpec::parse("./repo:/workspace:cow")?);
    cfg.net = NetConfig {
        enabled: true,
        allow_hosts: vec!["example.com".into()],
        ..NetConfig::default()
    };
    let parent = Vm::boot(cfg)?;
    let snap = parent.snapshot()?;

    // Boot a policy-guarded branch that freezes guest execution on sensitive reads
    let guarded = snap.boot_branch(
        None,
        Some(MonitorConfig {
            ask_sensitive_read: true,
            freeze_on_ask: true,
            approval_callback: Some(Arc::new(|prompt| {
                eprintln!("blocked sensitive read: {}", prompt.target);
                ApprovalDecision::DenyOnce
            })),
            ..MonitorConfig::default()
        }),
    )?;

    // Inspect live guest processes from SharedMemory even while paused
    guarded.pause();
    println!("guest processes: {:?}", guarded.active_processes());
    let _ = guarded.resume();

    // Maintain a pre-warmed branch pool for < 1 ms acquire()
    let pool = snap.warm_pool(2, None, None)?;
    let warm_vm = pool.acquire()?;
    println!(
        "{}",
        warm_vm.exec(&ExecOptions::shell("uname -sr"))?.stdout_lossy()
    );
    Ok(())
}
```

## Runnable Cargo Examples

Clone the repo and run any built-in example directly with `cargo run --release --example <name>`:

- [`examples/cow_diff.rs`](https://github.com/NJannasch/unkernel-rs/blob/main/examples/cow_diff.rs) — Draft-mode `:cow` edits + unified patch review
- [`examples/fork_counterfactual.rs`](https://github.com/NJannasch/unkernel-rs/blob/main/examples/fork_counterfactual.rs) — Parallel ~40 ms live `vm.fork()` branching
- [`examples/freeze_on_ask.rs`](https://github.com/NJannasch/unkernel-rs/blob/main/examples/freeze_on_ask.rs) — Interactive Freeze-on-Ask approval callback
- [`examples/python_warm_snapshot.rs`](https://github.com/NJannasch/unkernel-rs/blob/main/examples/python_warm_snapshot.rs) — Warm live-RAM checkpoint restore

Full Rustdoc lives on [docs.rs/unkernel-rs](https://docs.rs/unkernel-rs).
