# Embedding `unkernel-rs` in an Android App (JNI Example)

This minimal, self-contained example embeds **`unkernel-rs`** directly inside a standard unprivileged Android APK (`targetSdkVersion=36`, `minSdkVersion=24`, `android:extractNativeLibs="false"`, 16 KiB ELF page alignment) via Rust `cdylib` + JNI.

Verified live on an **Android 16 (`API 36`) KVM emulator** running under strict SELinux enforcement (`u:r:untrusted_app:s0`, non-root app UID):
- **Cold boot + Cranelift AOT compile + HMAC `.cwasm` cache** inside app-private `0700` storage (`getFilesDir()`): ~14 s
- **Warm boot + full command execution** from cached `.cwasm`: **~750 ms**
- **9P2000.L `:cow` workspace mount + unified diff** without modifying app-host files
- **Air-gapped by default** plus opt-in domain-allowlisted HTTPS (`NetConfig { enabled: true, allow_hosts: ["example.com"] }`)

> **Licensing note:** This example never bundles GPL-2.0 `unkernel.wasm` or distro `.erofs` images. On first launch, `unkernel-rs` downloads and SHA-256-verifies them directly into the app's private `getFilesDir()/uk-cache` directory.

## Prerequisites

- Rust stable with Android target(s):
  ```bash
  rustup target add aarch64-linux-android x86_64-linux-android
  ```
- Android SDK + NDK (r27+) + `build-tools` (35/36) + `platforms;android-36` + JDK 17 (`javac`, `keytool`)
- `ANDROID_HOME` set (e.g. `export ANDROID_HOME="$HOME/Android/Sdk"`)

## Build & Run

```bash
# Build for x86_64 Android emulator (or ABI=arm64-v8a for real ARM64 phones)
cd examples/android-app
ABI=x86_64 ./build-and-run.sh
```

To build only (without installing to a connected device/emulator):

```bash
ABI=arm64-v8a INSTALL=0 ./build-and-run.sh
# -> dist/unkernel-demo-arm64-v8a.apk
```

After launching, view the live output on-screen or via:

```bash
adb logcat -s UnkernelDemo:I
```
