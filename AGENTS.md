# unkernel-rs

Native Rust + `wasmtime` host library and CLI for [`pithings/unkernel`](https://github.com/pithings/unkernel) — booting an unmodified Linux 7.x Wasm kernel and `aarch64` Alpine/Debian rootfs without Node.js, V8, JSPI, Docker, or `/dev/kvm`.

## Architecture

- **Library + binary crate:** `src/lib.rs` exports the embeddable Rust API (`Vm`, `VmConfig`, `ExecOptions`, `Mount`); `src/main.rs` provides the `unkernel-rs` CLI (`exec`, `shell`, `serve`, `bench`, `fetch`).
- **Task switching without JSPI:** Unpacks the SMP kernel patch (`unkernel.kernel.smp.kwpatch`) natively in `src/kwpatch.rs`. The vCPUs share linear memory and initialize passive data segments once. Each vCPU runs one Linux task at a time, handing its 5 mutable Wasm globals and execution token between per-task `Store`s on OS threads. Secondary CPUs start at `kw_secondary_entry(idle)`. The host supports 1 to 16 vCPUs and defaults to one.
- **Guest JIT:** `src/jit.rs` implements `kw_host_jit_*` using Cranelift (`wasmtime::Module::new`). JIT slots and their epoch belong to one vCPU and are synchronized across that CPU's per-task `Store`s.
- **Host I/O & isolation:** `src/vsock.rs`, `src/kwtty.rs`, and `src/fs9p.rs` expose structured `exec` and scoped host 9P2000.L mounts without exposing host networking or host paths outside configured mounts. `src/sandbox.rs` applies `wasmtime` resource/epoch limits and Linux Landlock + `PR_SET_NO_NEW_PRIVS` self-sandboxing.

## Licensing Boundary

This repository is dual-licensed MIT OR Apache-2.0. Do **not** commit `unkernel.wasm` (GPL-2.0-only) or distro `.erofs` images into Git; fetch and cache them at runtime in `~/.cache/unkernel-rs/` with pinned SHA-256 verification.

## Documentation Maintenance

Keep the reference docs synchronized whenever public interfaces change:
- **CLI flags / subcommands (`src/main.rs`) & MCP tools (`src/mcp.rs`):** update `docs/cli.md`, `llms.txt`, and `skills/unkernel-rs/SKILL.md`.
- **Python bindings (`bindings/python/src/lib.rs`, `mcp.py`):** update `bindings/python/python/unkernel_rs/__init__.pyi` and `docs/python.md`.
- **UniFFI Kotlin/Swift bindings (`bindings/uniffi/src/lib.rs`) & Android support:** update `docs/android-and-mobile.md`.
- Keep `docs/index.md` updated as the GitHub Pages landing page (`/docs` on `main`).

## Build & Verify

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --release
cargo run --release -- exec -- uname -a
```
