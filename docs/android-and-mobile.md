# Android, Kotlin & Swift Guide (`unkernel-rs`)

Easy-to-digest guide for running Linux 7.x micro-VMs on **Android** (no root required) and **Apple platforms** — via Termux CLI, Python wheels, UniFFI Kotlin, or UniFFI Swift.

> **Air-gapped by default:** Every VM starts with zero outbound network access and zero host filesystem mounts until you explicitly enable `net` / `allowHosts` or `mounts`.

## Which Integration Should I Pick?

| Use Case | Recommended Path | Artifact / Location |
| --- | --- | --- |
| Interactive Linux terminal & scripts on Android | **Termux CLI** (`aarch64-linux-android`) | [GitHub Releases](https://github.com/NJannasch/unkernel-rs/releases) or `cargo install unkernel-rs` |
| Python scripts / AI agents on Android 3.13+ | **PEP 738 Python Wheel** (`pip install unkernel-rs`) | `android_24_arm64_v8a` / `android_24_x86_64` |
| Native Android APK (Kotlin / Jetpack Compose) | **UniFFI Kotlin Bindings** (`dev.unkernel.uniffi`) | [`bindings/uniffi/`](https://github.com/NJannasch/unkernel-rs/tree/main/bindings/uniffi) · [`examples/android-kotlin/`](https://github.com/NJannasch/unkernel-rs/tree/main/examples/android-kotlin) |
| Minimal C/JNI Android embedding | **Raw JNI Example** | [`examples/android-app/`](https://github.com/NJannasch/unkernel-rs/tree/main/examples/android-app) |
| macOS / iOS native app or CLI | **UniFFI Swift Bindings** (`Unkernel`) | [`bindings/uniffi/swift/`](https://github.com/NJannasch/unkernel-rs/tree/main/bindings/uniffi/swift) · [`bindings/uniffi/examples/swift-cli/`](https://github.com/NJannasch/unkernel-rs/tree/main/bindings/uniffi/examples/swift-cli) |

---

## 1. Termux CLI (Android, No Root)

Download the precompiled `aarch64-linux-android` (or `x86_64-linux-android`) archive from GitHub Releases (NDK API 24+, 16 KiB ELF page alignment for Android 15/16), or build directly in Termux:

```bash
pkg install rust clang
cargo install unkernel-rs
```

Quick commands:

```bash
# Check environment & cache
unkernel-rs doctor

# Boot Alpine (air-gapped)
unkernel-rs exec -- uname -a

# Pull and run a Docker/OCI image without dockerd
unkernel-rs exec --net --image alpine:3.21 -- cat /etc/os-release

# Boot Debian with extra RAM (recommended on Android to avoid guest OOM)
unkernel-rs shell --distro debian --mem 512

# Reclaim storage by clearing downloaded distro + OCI images
unkernel-rs cache status
unkernel-rs cache clear
```

---

## 2. Python on Android (PEP 738)

For Python 3.13+ PEP 738 Android runtimes, `pip install unkernel-rs` ships prebuilt `cp39-abi3-android_24_arm64_v8a` and `cp39-abi3-android_24_x86_64` wheels. See [`docs/python.md`](python.md) for the complete `import unkernel_rs` API.

---

## 3. Kotlin (Android APK) via UniFFI

The [`bindings/uniffi/`](https://github.com/NJannasch/unkernel-rs/tree/main/bindings/uniffi) crate exposes idiomatic Kotlin bindings (`dev.unkernel.uniffi`) generated with UniFFI 0.33, plus a complete Material 3 APK example in [`examples/android-kotlin/`](https://github.com/NJannasch/unkernel-rs/tree/main/examples/android-kotlin).

### Key Android Requirement: Private `0700` `homeDir`

Always pass an app-private `0700` directory under `context.filesDir` as `homeDir` (and `cacheDir` if desired) so `unkernel-rs` can store HMAC-signed `.cwasm` AOT caches safely inside `u:r:untrusted_app:s0` (~550–750 ms warm boot on Android 16).

### Minimal Kotlin Example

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
    override fun onApproval(prompt: ApprovalPrompt): ApprovalAction {
        // Guest Linux kernel & clock stay frozen while your UI prompts the user!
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
    val branch = vm.fork(defaultRestoreConfig().copy(mounts = emptyList()))
    println(branch.shell("cat /work/out.txt", null, 15_000u).stdoutText)
    branch.shutdown()
} finally {
    vm.shutdown()
    vm.close()
}
```

### Building the Android Module

```bash
rustup target add aarch64-linux-android x86_64-linux-android
export ANDROID_HOME="$HOME/Android/Sdk"
cd bindings/uniffi
./scripts/build-android.sh
```

Generates 16 KiB-aligned `libunkernel_uniffi.so` (`arm64-v8a`, `x86_64`), Kotlin sources under `android/src/main/kotlin/dev/unkernel/uniffi/`, and a ready-to-include Gradle library module (`net.java.dev.jna:jna:5.17.0@aar`).

---

## 4. Swift (macOS / iOS) via UniFFI

```swift
import Unkernel

var opts = defaultVmOptions()
opts.mounts = ["./repo:/work:cow"]

let vm = try UnkernelVm.boot(options: opts, approval: nil, audit: nil)
defer { vm.shutdown() }

let res = try vm.shell(script: "uname -a && echo hi > /work/out.txt", user: nil, timeoutMs: 15_000)
print(res.stdoutText)
print(try vm.workspaceDiff(guestPath: "/work").unifiedDiff)

let snap = try vm.ramSnapshot()
try snap.saveKwsnap(path: "warm.kwsnap")
```

Build bindings with `cd bindings/uniffi && ./scripts/build-swift.sh`.

---

## 5. UniFFI API Reference (Kotlin & Swift)

> Note: UniFFI maps Rust `snake_case` to `camelCase` in Kotlin and Swift (e.g. `memory_mib` → `memoryMib`, `workspace_diff` → `workspaceDiff`).

### Top-Level Functions
- `unkernelVersion() -> String` — Pinned upstream `unkernel` kernel version.
- `defaultVmOptions() -> VmOptions` — Air-gapped defaults (`memoryMib = 128`, `cpus = 1`, `distro = "alpine"`, `net = false`).
- `defaultRestoreConfig() -> RestoreConfig` — Empty override set for `fork()` / `restore()`.
- `doctorInfo(cacheDir: String?) -> DoctorInfo` — Host readiness summary (`version`, `unkernelVersion`, `os`, `arch`, `cacheDir`, `readyOffline`, `landlockAbi`).

### `VmOptions` Fields
- **Compute & images:** `memoryMib` (`48..=2048`, default `128`), `cpus` (`1..=16`, default `1`), `distro` (`"alpine"`, `"debian"`, `"freebsd"`), `image` (OCI ref), `cacheDir`, `homeDir`, `offline`.
- **Mounts & isolation:** `mounts` (`"HOST:GUEST[:ro|:rw|:cow]"`), `sandbox` (automatically skipped on Android/macOS/iOS), `vmTimeoutMs`, `timeWarp`.
- **Networking & TLS:** `net` (default `false`), `allowLan`, `allowHosts`, `portForwards`, `sinkhole`, `vmiTls`.
- **Freeze-on-Ask:** `askNet`, `askFsWrite`, `askSensitiveRead`, `freezeOnAsk`.

### `UnkernelVm` Methods
- `UnkernelVm.boot(options, approval?, audit?)` — Boot a VM.
- `exec(cmd, user?, timeoutMs?) -> ExecOutput` / `shell(script, user?, timeoutMs?) -> ExecOutput` — Returns `exitCode`, `signal`, `pid`, `stdout`, `stderr`, `stdoutText`, `stderrText`.
- `workspaceDiff(guestPath) -> DiffSummary` (`created`, `modified`, `deleted`, `unifiedDiff`), `commitWorkspace(guestPath)`, `discardWorkspace(guestPath)`.
- `fork(restore?) -> UnkernelVm` — Live ~40 ms clone with freshly reseeded guest RNG (`RestoreConfig`: `mounts`, `net`, `allowLan`, `allowHosts`, `sinkhole`, `offline`, `vmTimeoutMs`).
- `ramSnapshot() -> UnkernelRamSnapshot` — Supports `save(path)` (`.ukram`), `saveUncompressed(path)`, `saveKwsnap(path)` (`KWSNAP1`, portable between desktop x86_64 and Android arm64), `savedBytes()`, `UnkernelRamSnapshot.load(path)`, and `restore(restore?, approval?, audit?)`.
- `activeProcesses() -> List<GuestProcess>` (`pid`, `tgid`, `ppid`, `comm`), `pause()`, `resume()`, `bootStats() -> BootStats`, `shutdown()`.

### Callback Interfaces
- `ApprovalDelegate.onApproval(prompt: ApprovalPrompt) -> ApprovalAction`
  - `ApprovalPrompt`: `approvalId`, `kind`, `target`, `detail?`, `procInfo?`
  - `ApprovalAction`: `ALLOW_ONCE`, `ALLOW_ALWAYS`, `DENY_ONCE`, `DENY_ALWAYS`
- `AuditDelegate.onAuditJson(eventJson: String)` — Receives structured host-side audit JSON events.

---

## 6. Android Tips & Troubleshooting

- **Processes killed inside Debian/Alpine:** `--mem` defaults to `128` MiB and `unkernel-rs exec` defaults to `--timeout-ms 30000`. Pass `--mem 512` (especially for Debian `apt`/`dpkg`) and `--console` to check guest `dmesg` for OOM messages, and raise `--timeout-ms` for long `exec` commands.
- **Entire Termux process exits (`Killed`):** Android's `lmkd` or battery optimizer can kill background Termux sessions. Run `termux-wake-lock` and set Termux battery usage to **Unrestricted**.
- **Storage on Android:** `--disk <path>` creates a **sparse** 4 GiB `ext4` image (only written blocks take space on Termux's internal `ext4`/`f2fs`), while `--mount <dir>:/work:rw` grows dynamically with host storage. To expand `--disk` past 4 GiB, run `truncate -s 8G <path>` while the VM is stopped (`kwbox growfs` resizes `/data` automatically on next boot). Use `unkernel-rs cache clear` to free cached distro & OCI images.
- **GUI apps via Termux-X11:** Start `termux-x11 :0 -listen tcp` (with `DISPLAY=:0 xhost +127.0.0.1`), boot with `--net --allow-lan`, and set `DISPLAY=10.0.2.2:0` inside the guest — avoids installing `Xvfb`/`mesa` in the VM. See [Advanced Recipes](recipes.md) for full `podman`, `dockerd`, OpenRC/systemd, and Termux-X11 walkthroughs.
- **Landlock:** Linux Landlock (`--sandbox`) is automatically skipped on Android; Android's `u:r:untrusted_app:s0` SELinux sandbox and Wasmtime's linear-memory sandbox remain active.
