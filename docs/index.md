# `unkernel-rs` Documentation

Embeddable Linux 7.x micro-VM sandbox for CLI, Python, Rust, Kotlin/Android, Swift, and MCP agents — zero Docker, zero KVM, zero Node.js, zero root.

> **Air-gapped by default:** Every VM starts with zero outbound network access and zero host filesystem mounts until explicitly opted in.

## Reference Guides

- **[General Examples (`examples.md`)](examples.md)** — Copy-pasteable recipes for CLI, Rust, Python, and Android (Termux + Kotlin APK).
- **[CLI Reference (`cli.md`)](cli.md)** — Every `unkernel-rs` subcommand, flag, NDJSON `serve` protocol field, 12 MCP tools, cache management (`cache status`, `cache clear`, `images --clear`), and storage behavior.
- **[Python Bindings Reference (`python.md`)](python.md)** — Complete `import unkernel_rs` API (`Vm`, `VmSnapshot`, `VmPool`, `RamSnapshot`, `TimelineRecorder`, `VsockStream`, callbacks, and `unkernel-mcp`).
- **[Android, Kotlin & Swift Guide (`android-and-mobile.md`)](android-and-mobile.md)** — Termux CLI, PEP 738 Android Python wheels, UniFFI Kotlin (Android APK), UniFFI Swift (macOS/iOS), Freeze-on-Ask callbacks, and Android troubleshooting.
- **[Rust API Docs (docs.rs)](https://docs.rs/unkernel-rs)** — Generated Rustdoc for the `unkernel-rs` crate.
- **[GitHub Repository](https://github.com/NJannasch/unkernel-rs)** · **[`llms.txt`](https://github.com/NJannasch/unkernel-rs/blob/main/llms.txt)** · **[`SECURITY.md`](https://github.com/NJannasch/unkernel-rs/blob/main/SECURITY.md)**
