# Security Policy

## Threat Model & Isolation Rings

`unkernel-rs` runs untrusted Linux workloads inside three concentric defense-in-depth rings:

1. **Ring 1 — Outer OS Sandbox (`--sandbox`, Linux Landlock ABI v4+):**
   - Applies `PR_SET_NO_NEW_PRIVS` and Landlock rules to the VM worker spawner thread before any guest code runs (leaving the calling thread/library host unaffected).
   - Restricts host filesystem access strictly to explicitly configured `--mount` directories (or zero host paths when unmounted).
   - Blocks outbound host TCP `bind`/`connect` at the Linux kernel level when networking is disabled or `--sinkhole` is active.
   - Use `--require-sandbox` to fail closed if Landlock is unavailable on the host kernel.

2. **Ring 2 — WebAssembly Runtime & Host TCB (`wasmtime`):**
   - Guest Linux runs as a WebAssembly module inside `wasmtime` with bounded `SharedMemory` (`48..=2048 MiB`), `StoreLimits`, and epoch-based preemption (`--vm-timeout-ms`, Freeze-on-Ask).
   - **Host imports (TCB):** The guest only interacts with the host through `unkernel`'s virtual hardware imports (`wasm_driver_block_*`, `wasm_driver_net_*`, `wasm_driver_vsock_*`, `wasm_driver_console_*`, `wasm_snapshot_point`, `wasm_jit_*`) and `unkernel_rs`'s interruptible `atomic_wait32`/`atomic_wait64` wrappers.
   - **JIT validation (`src/jit.rs`):** Guest-emitted aarch64→Wasm JIT fragments are structurally validated before compilation (data segments, memory declarations, and unsupported table/element operations are rejected).
   - **Network & Secret Controls:** Air-gapped by default. Optional NAT (`--net`) enforces SSRF/LAN blocking, `--allow-host` DNS + TLS SNI / HTTP `Host` verification, `--sinkhole` local 200-OK trapping, and `--secret` host-side credential injection with response scrubbing (guest processes only ever see opaque `UK_SECRET_*` placeholders).
   - **Host-side Introspection & Approvals:** Level-3 VMI reads guest `struct task_struct` and TLS session keys directly from `SharedMemory` outside guest reach; `--freeze-on-ask` halts every vCPU and the guest monotonic clock until an operator or policy callback decides.

3. **Ring 3 — Guest OS (Linux 7.x / Alpine / Debian / OCI):**
   - Treated as fully untrusted (including guest `root`). Compromising the guest kernel cannot access host files outside explicit `:rw` mounts, bypass `:cow` staging, forge VMI telemetry, or reach disallowed networks.

## Supply-Chain & Artifact Integrity

- **Pinned kernels & distros:** Default `unkernel.wasm`, `alpine.erofs`, `debian.erofs`, and FreeBSD artifacts are verified against hardcoded SHA-256 digests over HTTPS.
- **Authenticated AOT cache:** On-disk `.cwasm` artifacts are authenticated with a per-user HMAC key stored outside the cache directory; tampered entries fall back to recompilation from verified Wasm.
- **OCI images:** Every manifest, config, and layer is size-bounded and SHA-256 verified before extraction; symlinks and path traversals are constrained to the staged rootfs.
- **Untrusted snapshots (`.ukram`, `.uksnap`, `KWSNAP1`):** Portable snapshot loads enforce conservative CPU, memory, header-size, chunk-bound, and trailing-byte checks. Host capabilities (mounts, network policies, approvals, local kernel selection) always come from the loading host's configuration, never from the snapshot file.

## Known Limitations

- **OS sandbox scope:** Landlock (`--sandbox`) is Linux-only. On macOS and Windows, isolation relies on Ring 2 (`wasmtime` memory/capability isolation and host-enforced 9P/NAT boundaries).
- **Spectre / side channels:** Like other userspace Wasm sandboxes, `unkernel-rs` does not mitigate host CPU microarchitectural side channels between co-located tenants; use dedicated hardware or VM boundaries for strict multi-tenant secrecy.
- **Guest memory forensics & secrets:** Live-RAM snapshots (`.ukram` / `KWSNAP1`) contain full non-free guest memory and should be treated as sensitive (`0600` permissions are applied by timeline recorders).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via **GitHub Security Advisories**:
- https://github.com/NJannasch/unkernel-rs/security/advisories/new

Include a minimal reproduction (CLI flags, Rust/Python snippet, or malformed artifact) and affected version. We aim to acknowledge reports within 48 hours and coordinate a fix and advisory before public disclosure.
