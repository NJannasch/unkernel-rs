# `unkernel-rs` Documentation

Embeddable Linux 7.x micro-VM sandbox for CLI, Python, Rust, Kotlin/Android, Swift, and MCP agents — zero Docker, zero KVM, zero Node.js, zero root.

> **Air-gapped by default:** Every VM starts with zero outbound network access and zero host filesystem mounts until explicitly opted in.

## Reference Guides

- **[CLI Reference (`cli.md`)](cli.md)** — Every `unkernel-rs` subcommand, flag, NDJSON `serve` protocol field, cache management (`cache status`, `cache clear`, `images --clear`), environment variable, and storage/sparse-disk behavior.
- **[Python Bindings Reference (`python.md`)](python.md)** — Complete `import unkernel_rs` API (`Vm`, `VmSnapshot`, `VmPool`, `RamSnapshot`, `TimelineRecorder`, `VsockStream`, callbacks, and `unkernel-mcp`).
- **[Android, Kotlin & Swift Guide (`android-and-mobile.md`)](android-and-mobile.md)** — Termux CLI, PEP 738 Android Python wheels, UniFFI Kotlin (Android APK), UniFFI Swift (macOS/iOS), Freeze-on-Ask callbacks, and Android troubleshooting.
- **[Rust API Docs (docs.rs)](https://docs.rs/unkernel-rs)** — Generated Rustdoc for the `unkernel-rs` crate.
- **[LLM Discovery (`llms.txt`)](../llms.txt)** & **[Security Threat Model (`SECURITY.md`)](../SECURITY.md)** — Concise agent reference and 3-ring isolation boundaries.
