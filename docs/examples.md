# General Examples (CLI, Rust, Python & Android)

Copy-pasteable starter recipes across **CLI**, **Rust**, **Python**, and **Android (Termux & Kotlin)** covering the most common `unkernel-rs` workflows.

> **Air-gapped by default:** Every example runs with **zero outbound network access** unless `--net`, `--allow-host`, `net=True`, or `allow_hosts` is explicitly set.

---

## 1. CLI Quick Recipes

```bash
# 1. Air-gapped command execution
unkernel-rs exec -- uname -a

# 2. Safe draft-mode (:cow) folder mount with unified diff preview (host untouched)
unkernel-rs exec --sandbox -m ./repo:/work:cow --show-diff -- sh -c 'echo hello >> /work/README.md'

# 3. Commit :cow edits to host only if tests exit 0
unkernel-rs exec --sandbox -m ./repo:/work:cow --commit-cow -- sh -c 'pytest /work'

# 4. Run any Docker/OCI linux/arm64 image without Docker daemon
unkernel-rs exec --net --image python:3.13-alpine -- python3 -c 'print(6 * 7)'

# 5. Domain-allowlisted HTTPS + host-side secret injection (guest never sees raw token)
unkernel-rs exec --sandbox --secret GITHUB_TOKEN@api.github.com -- \
  sh -c 'wget -qO- --header="Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'

# 6. Warm-checkpoint once, then restore in ~40 ms
unkernel-rs checkpoint -o warm.ukram -- sh -c 'echo ready > /tmp/state.txt'
unkernel-rs exec --from warm.ukram -- cat /tmp/state.txt

# 7. Inspect or clear downloaded distro + OCI image caches
unkernel-rs cache status
unkernel-rs cache clear --dry-run
unkernel-rs cache clear
```

---

## 2. Rust Library (`cargo add unkernel-rs`)

### Air-Gapped `:cow` Execution, Live `fork()`, and `KWSNAP1` Checkpoint

```rust
use unkernel_rs::{ExecOptions, MountSpec, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    // Boot an air-gapped Linux 7.x VM with a Copy-on-Write (:cow) workspace mount
    let mut cfg = VmConfig::default();
    cfg.mounts.push(MountSpec::parse("./repo:/work:cow")?);
    let vm = Vm::boot(cfg)?;

    let res = vm.exec(&ExecOptions::shell("echo hello > /work/out.txt && uname -sr"))?;
    println!("stdout: {}", res.stdout_lossy());

    // Review staged edits without touching ./repo on the host
    println!("{}", vm.workspace_diff_unified("/work")?);

    // Clone the live running VM in ~40 ms (freshly reseeded guest RNG)
    let branch = vm.fork()?;
    let b_res = branch.exec(&ExecOptions::shell("cat /work/out.txt"))?;
    println!("branch: {}", b_res.stdout_lossy());

    // Save a portable KWSNAP1 live-RAM checkpoint (works across desktop & Android)
    vm.ram_snapshot()?.save_kwsnap("warm.kwsnap")?;

    // Commit staged changes back to ./repo only when satisfied
    vm.commit_workspace("/work")?;
    Ok(())
}
```

### Opt-In Allowlisted Networking & Freeze-on-Ask Policy

```rust
use std::sync::Arc;
use unkernel_rs::{
    ApprovalDecision, ExecOptions, MonitorConfig, NetConfig, Vm, VmConfig,
};

fn main() -> wasmtime::Result<()> {
    let mut cfg = VmConfig::default();
    cfg.net = NetConfig {
        enabled: true,
        allow_hosts: vec!["example.com".into()],
        ..NetConfig::default()
    };
    cfg.monitor = MonitorConfig {
        ask_net: true,
        freeze_on_ask: true,
        approval_callback: Some(Arc::new(|prompt| {
            // Entire guest kernel & clock stay frozen until this returns
            if prompt.target.contains("example.com") {
                ApprovalDecision::AllowOnce
            } else {
                ApprovalDecision::DenyOnce
            }
        })),
        ..MonitorConfig::default()
    };

    let vm = Vm::boot(cfg)?;
    let res = vm.exec(&ExecOptions::shell("wget -qO- https://example.com | head -n 1"))?;
    println!("{}", res.stdout_lossy());
    Ok(())
}
```

---

## 3. Python (`pip install unkernel-rs`)

### Air-Gapped `:cow` Edits, Unified Patch Review & Live `vm.fork()`

```python
import unkernel_rs

with unkernel_rs.Vm(mounts=["./repo:/work:cow"], sandbox=True) as vm:
    vm.shell("echo base > /work/state.txt")

    # Try two candidate edits in parallel/separate ~40 ms live clones
    with vm.fork(mounts=["./repo:/work:cow"]) as candidate_a:
        res = candidate_a.shell("echo fix_a >> /work/state.txt")
        patch = candidate_a.workspace_diff_unified("/work")
        print(patch)
        if res.ok:
            candidate_a.commit_workspace("/work")  # host updated only on commit
```

### Zero-Daemon OCI Image + Domain Allowlist + Freeze-on-Ask

```python
import unkernel_rs

def approve(req: dict) -> str:
    # Entire guest kernel is paused while this callback executes
    return "allow_once" if "pypi.org" in req["target"] else "deny_once"

with unkernel_rs.Vm(
    image="python:3.13-alpine",
    allow_hosts=["pypi.org"],
    ask_net=True,
    freeze_on_ask=True,
    on_approval=approve,
) as vm:
    res = vm.exec(["python3", "-c", "import platform; print(platform.platform())"])
    print(res.stdout_text)
```

### Portable Live-RAM Checkpoints (`.ukram` / `KWSNAP1`)

```python
import unkernel_rs

with unkernel_rs.Vm() as vm:
    vm.shell("echo warm > /tmp/ready.txt")
    vm.ram_snapshot().save_kwsnap("warm.kwsnap")

with unkernel_rs.RamSnapshot.load("warm.kwsnap").restore(sinkhole=True) as restored:
    print(restored.shell("cat /tmp/ready.txt").stdout_text)
```

---

## 4. Android (Termux & Kotlin APK)

### Termux CLI (Unrooted Android)

```bash
# Run Alpine air-gapped
unkernel-rs exec -- uname -a

# Run Debian with 512 MiB RAM (recommended for apt/dpkg on Android)
unkernel-rs shell --distro debian --mem 512

# Mount a Termux folder dynamically (:rw) or in draft mode (:cow)
unkernel-rs exec -m "$HOME/project:/work:cow" --show-diff -- sh -c 'ls -la /work'

# Free downloaded image storage
unkernel-rs cache clear
```

### Kotlin Android App (UniFFI `dev.unkernel.uniffi`)

```kotlin
import dev.unkernel.uniffi.*
import java.io.File

val homeDir = File(context.filesDir, "uk-home").apply {
    mkdirs()
    setReadable(true, true)
    setWritable(true, true)
    setExecutable(true, true)
}

val opts = defaultVmOptions().copy(
    memoryMib = 256u,
    homeDir = homeDir.absolutePath,
    mounts = listOf("${File(context.filesDir, "work").absolutePath}:/work:cow"),
    net = true,
    allowHosts = listOf("api.github.com"),
    askNet = true,
    freezeOnAsk = true,
)

val approval = object : ApprovalDelegate {
    override fun onApproval(prompt: ApprovalPrompt): ApprovalAction =
        if (prompt.target.contains("api.github.com")) ApprovalAction.ALLOW_ONCE
        else ApprovalAction.DENY_ONCE
}

val vm = UnkernelVm.boot(opts, approval, null)
try {
    val res = vm.shell("uname -a && echo hi > /work/out.txt", null, 15_000u)
    println(res.stdoutText)
    println(vm.workspaceDiff("/work").unifiedDiff)
} finally {
    vm.shutdown()
    vm.close()
}
```

See the complete references in [`cli.md`](cli.md), [`python.md`](python.md), and [`android-and-mobile.md`](android-and-mobile.md).
