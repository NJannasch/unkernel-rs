# `unkernel-rs` Kotlin (Android) & Swift Bindings (UniFFI)

Idiomatic **Kotlin (Android / JVM)** and **Swift (macOS / iOS)** bindings for [`unkernel-rs`](../../README.md), generated from a single Rust proc-macro crate using Mozilla **UniFFI 0.33**.

> **Air-gapped by default:** Every `UnkernelVm` starts with zero outbound network access (`net = false`) until you explicitly enable `net = true` or `allowHosts`.

## What's Exposed

- `UnkernelVm.boot(options, approval, audit)` — boot Linux 7.x micro-VMs (Alpine, Debian, FreeBSD, or OCI `--image`s), with `homeDir` support for Android's `context.filesDir` private `0700` `.cwasm` cache.
- `vm.shell(...)` / `vm.exec(...)` — structured stdout/stderr bytes + UTF-8 text and exit status.
- `vm.workspaceDiff(...)` / `vm.commitWorkspace(...)` / `vm.discardWorkspace(...)` — draft-mode `:cow` 9P overlays with unified patch previews.
- `vm.fork(...)` & `UnkernelRamSnapshot` (`load` / `save` / `saveKwsnap` / `restore`) — ~40 ms live-RAM clones and architecture-portable `.ukram` / `KWSNAP1` checkpoints (transferable between x86_64 desktop and ARM64 Android!).
- `ApprovalDelegate` & `AuditDelegate` — foreign callback interfaces enabling native Android/iOS **Freeze-on-Ask** dialogs that pause the guest Linux kernel mid-syscall until the user approves or denies.
- `doctorInfo(...)`, `vm.activeProcesses()`, `vm.pause()`, `vm.resume()`, `vm.bootStats()`.

---

## Kotlin (Android) Quickstart

```kotlin
import dev.unkernel.uniffi.*
import java.io.File

// 1. Configure air-gapped VM with :cow workspace and Freeze-on-Ask approval callback
val homeDir = File(context.filesDir, "uk-home").apply {
    mkdirs()
    setReadable(true, true)
    setWritable(true, true)
    setExecutable(true, true)
}

val opts = defaultVmOptions().copy(
    homeDir = homeDir.absolutePath,
    cacheDir = File(context.filesDir, "uk-cache").absolutePath,
    mounts = listOf("${File(context.filesDir, "work").absolutePath}:/work:cow"),
    net = true,
    allowHosts = listOf("api.github.com"),
    askNet = true,
    freezeOnAsk = true,
)

val approval = object : ApprovalDelegate {
    override fun onApproval(prompt: ApprovalPrompt): ApprovalAction {
        // Guest Linux kernel & clock are frozen while you prompt the user!
        return if (prompt.target.contains("api.github.com")) {
            ApprovalAction.ALLOW_ONCE
        } else {
            ApprovalAction.DENY_ONCE
        }
    }
}

val vm = UnkernelVm.boot(opts, approval, null)
try {
    val res = vm.shell("uname -a && echo hi > /work/out.txt", null, 15_000u)
    println(res.stdoutText)
    println(vm.workspaceDiff("/work").unifiedDiff)

    // Fork a live branch (~40 ms) or save a portable KWSNAP1 checkpoint
    val branch = vm.fork(null)
    println(branch.shell("cat /work/out.txt", null, 15_000u).stdoutText)
    branch.close()
} finally {
    vm.close()
}
```

### Build the Android Library Module (`jniLibs` + generated Kotlin)

```bash
rustup target add aarch64-linux-android x86_64-linux-android
export ANDROID_HOME="$HOME/Android/Sdk"
cd bindings/uniffi
./scripts/build-android.sh
```

This builds 16 KiB-aligned `libunkernel_uniffi.so` binaries for `arm64-v8a` and `x86_64`, generates `android/src/main/kotlin/dev/unkernel/uniffi/unkernel_uniffi.kt`, and prepares the Gradle module in `android/` (`build.gradle.kts` with `net.java.dev.jna:jna:5.17.0@aar`).

---

## Swift (macOS / iOS) Quickstart

```swift
import Unkernel

var opts = defaultVmOptions()
opts.mounts = ["./repo:/work:cow"]

let vm = try UnkernelVm.boot(options: opts, approval: nil, audit: nil)
defer { vm.close() }

let res = try vm.shell(script: "uname -a && echo hi > /work/out.txt", user: nil, timeoutMs: 15_000)
print(res.stdoutText)
print(try vm.workspaceDiff(guestPath: "/work").unifiedDiff)

// Portable live-RAM checkpoint
let snap = try vm.ramSnapshot()
try snap.saveKwsnap(path: "warm.kwsnap")
```

### Generate Swift Bindings

```bash
cd bindings/uniffi
./scripts/build-swift.sh
```
