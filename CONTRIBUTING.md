# Contributing to `unkernel-rs`

Thanks for your interest in contributing to `unkernel-rs`! Bug reports, docs improvements, examples, and pull requests are all welcome.

## Scope: What Fits in Core vs. Companion Crates

`unkernel-rs` aims to stay a fast, lean, rootless Linux-in-WebAssembly host library, CLI, and language-binding suite (`Rust`, `Python`, `Kotlin`, `Swift`).

- **Great fit for core:**
  - Startup, snapshot, and memory density improvements (e.g., `MAP_PRIVATE` CoW RAM checkpoints, warm pool optimizations, cache resilience when `$HOME` is read-only).
  - Hardening and reliability across `exec`, `serve`, `mcp`, `wrap-mcp`, 9P mounts, networking, and cross-platform builds (Linux, macOS, Windows, Android).
  - Clean extension points (`NetDeviceFactory`, host service hooks, restore options) that let downstream tools build without forking.
  - Documentation, runnable examples, and regression tests.
- **Better as a companion crate / external project:**
  - Heavy GUI/desktop/GPU/audio stacks (Wayland compositors, Vulkan hosts, audio servers) or product-specific backend integrations. If you build a companion tool on top of `unkernel-rs` (like Cargo runners, NixOS images, or agent shells), open a Discussion so we can link it in the ecosystem showcase!

## Local Development & Checks

Before opening a PR, please run the relevant checks locally:

```bash
# Formatting & lints (CI runs clippy with -D warnings)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Fast unit tests
cargo test --lib

# Full integration suite (boots real Alpine Linux guests; downloads cached artifacts on first run)
cargo test --release
```

If you touch Python or UniFFI bindings:
- **Python (`bindings/python/`):** update `bindings/python/python/unkernel_rs/__init__.pyi` and `docs/python.md`, and run `pytest` in `bindings/python/`.
- **UniFFI (`bindings/uniffi/`):** update `docs/android-and-mobile.md`.
- **CLI / MCP (`src/main.rs`, `src/mcp.rs`):** keep `docs/cli.md`, `llms.txt`, and `skills/unkernel-rs/SKILL.md` in sync.

## Licensing Boundary

Code in this repository is dual-licensed under **MIT OR Apache-2.0**.

- By submitting a pull request, you agree that your contribution is licensed under the same `MIT OR Apache-2.0` terms.
- **Do not commit** `unkernel.wasm` (GPL-2.0-only) or distro `.erofs` images into Git. Runtime artifacts are downloaded on demand and verified against pinned SHA-256 hashes.

## Questions, Ideas & Large Changes

- For questions, showcases, or design ideas, open a [GitHub Discussion](https://github.com/NJannasch/unkernel-rs/discussions).
- For larger changes, please open an issue or short draft PR first so we can align on API shape and platform impact before you spend time polishing.
- For security issues, see [SECURITY.md](SECURITY.md) rather than opening a public issue.
