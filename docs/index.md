# `unkernel-rs` Documentation

Embeddable **Linux 7.x micro-VM sandbox** for CLI, Python, Rust, Kotlin/Android, Swift, and MCP agents — **zero Docker, zero KVM, zero Node.js, zero root** (powered by Wasmtime + [`pithings/unkernel`](https://github.com/pithings/unkernel)).

> **Air-gapped by default:** Every VM starts with zero outbound network access and zero host filesystem mounts until explicitly opted in.

## Quick Install

```bash
# Python (Linux, macOS, Windows, Android PEP 738)
pip install unkernel-rs

# Rust CLI & library
cargo install unkernel-rs
cargo add unkernel-rs
```

## Guides & References

- **[General Examples](examples.md)** — Copy-pasteable recipes for CLI, Rust, Python, and Android (Termux + Kotlin APK).
- **[CLI Reference](cli.md)** — Every `unkernel-rs` subcommand, flag, NDJSON `serve` protocol field, 12 MCP tools, cache management (`cache status`, `cache clear`, `images --clear`), and storage behavior.
- **[Python Bindings Reference](python.md)** — Complete `import unkernel_rs` API (`Vm`, `VmSnapshot`, `VmPool`, `RamSnapshot`, `TimelineRecorder`, `VsockStream`, callbacks, and `unkernel-mcp`).
- **[Android, Kotlin & Swift Guide](android-and-mobile.md)** — Termux CLI, PEP 738 Android Python wheels, UniFFI Kotlin (Android APK), UniFFI Swift (macOS/iOS), Freeze-on-Ask callbacks, and Android troubleshooting.

## Engineering Deep-Dives

- [Linux 7.x Inside an Unprivileged Android 17 APK (Pixel 8 Pro Benchmarks)](https://njannasch.dev/blog/linux-7-android-17-apk-unkernel-rs/)
- [A Linux VM in `pip install`: `unkernel-rs` for Python & AI Agents](https://njannasch.dev/blog/linux-vm-in-pip-install-unkernel-rs/)
- [Rootless Wasm Linux Sandboxing with `unkernel-rs`](https://njannasch.dev/blog/unkernel-rs-rootless-wasm-linux-sandbox/)

## Links

- **[GitHub Repository](https://github.com/NJannasch/unkernel-rs)** · **[Rust API Docs (docs.rs)](https://docs.rs/unkernel-rs)** · **[PyPI](https://pypi.org/project/unkernel-rs/)** · **[Crates.io](https://crates.io/crates/unkernel-rs)**
- **[`llms.txt`](https://github.com/NJannasch/unkernel-rs/blob/main/llms.txt)** · **[`SECURITY.md`](https://github.com/NJannasch/unkernel-rs/blob/main/SECURITY.md)**
