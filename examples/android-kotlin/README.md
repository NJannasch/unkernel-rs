# Unkernel Pocket — Kotlin Android Example (UniFFI)

An interactive 3-tab Material 3 Android app (`dev.unkernel.pocket`, `minSdk 24`, `targetSdk 36`, 16 KiB page-aligned) showcasing **`unkernel-rs`** via the idiomatic **UniFFI Kotlin** bindings (`bindings/uniffi/android`). Verified live on a **Pixel 8 Pro (Android 17 / API 37, `arm64-v8a`)** and an **Android 16 (`API 36`, `x86_64`)** emulator under strict `untrusted_app` SELinux enforcement.

## What You Can Test on a Real Phone or Emulator

- **Terminal tab:** Syntax-colored Linux shell with **`$` / `#` user↔root toggle**, command history (`↑`), 1-tap demo chips (`uname`, `Stage :cow`, `HTTPS test`, `Fork VM`, `KWSNAP1`, `VMI Procs`, `apk curl`), and a 5-check **`Self-Test`** scorecard.
- **`:cow Diff` tab (with live badge count):** Mounts app-private storage at `/work:cow`, previews staged changes in a GitHub-style colored unified diff while Android storage stays untouched, then lets you **Commit** or **Discard**.
- **`Security` tab (with live audit count):**
  - **Air-gapped by default** (`net = false`), plus live switches for **Allowlist** (editable domains, e.g. `example.com, dl-cdn.alpinelinux.org` for `apk add`) and **Full Net**.
  - **Native Freeze-on-Ask `AlertDialog`** (`ApprovalDelegate`): freezes the guest Linux 7.x kernel & monotonic clock mid-syscall on `/work` writes, outbound TCP connections, or sensitive reads until you tap **Allow Once**, **Allow Always**, or **Deny**.
  - **SharedMemory VMI Process Table (`vm.activeProcesses`)** & rolling **`AuditDelegate`** stream.
- **Live VM Fork & Portable `KWSNAP1` Checkpoint:** Clone a live running VM (`vm.fork`) and verify parent isolation, or save/reload/restore `warm.kwsnap` checkpoints.

> **Licensing note:** The APK never bundles GPL-2.0 `unkernel.wasm` or Alpine `.erofs`. On first launch, `unkernel-rs` downloads and SHA-256-verifies them into app-private `filesDir/uk-home/.cache/unkernel-rs` and compiles the HMAC-signed `.cwasm` AOT cache (~7–15 s cold; ~550 ms warm offline boots).

## Why Native `unkernel-rs` Instead of Wasm in a Browser?

Browser Wasm is unbeatable for zero-install shareable demos, but Android apps and on-device agent sandboxes hit browser walls quickly:
- **Direct networking (no relay server):** Air-gapped by default with opt-in `--allow-host` HTTPS and direct OCI image pulls — no CORS restrictions or external WebSocket proxy.
- **Real app storage + `:cow` diffs:** Mount `context.filesDir` over 9P2000.L `:cow`, inspect unified diffs, and commit/discard without browser OPFS eviction or missing `showDirectoryPicker()`.
- **Zero JSPI / COOP-COEP fragility:** Native `wasmtime` runs consistently across Android API 24–36 (`arm64-v8a` / `x86_64`) with HMAC-authenticated `.cwasm` AOT caching (~550 ms warm boot).
- **Native security hooks:** Pause the guest Linux kernel mid-syscall via `ApprovalDelegate` (`AlertDialog`), inspect processes from host SharedMemory VMI, and move portable `KWSNAP1` checkpoints between phone and desktop.

## Build & Install

```bash
# 1. Build UniFFI arm64-v8a + x86_64 native libs & Kotlin bindings (once)
cd bindings/uniffi
./scripts/build-android.sh

# 2. Build the universal debug APK (arm64-v8a + x86_64, 16 KiB aligned)
cd ../../examples/android-kotlin
./build-apk.sh
# -> app/build/outputs/apk/debug/app-debug.apk

# 3. Install to phone or emulator
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Or open `examples/android-kotlin/` directly in **Android Studio** (AGP 9.0 / Gradle 9.1+).
