# Changelog

Notable changes to `unkernel-rs`. Full commit history and compare links are available on [GitHub Releases](https://github.com/NJannasch/unkernel-rs/releases).

## [v0.18.1] - 2027-01-02

**Android 16/17 SELinux OCI cache fix, `-m` bind-mounts inside `--image`, JIT live-instance budget & shared `Module` cache, SLiRP backpressure/fast-retransmit, and single-vCPU `docker-dind.sh` improvements.**

- **Android SELinux OCI caching (`src/oci.rs`):** Replaced `cap_tempfile::TempFile::replace()` (`O_TMPFILE` + `linkat("/proc/self/fd/...")`, denied by Android SELinux under private `0700`/`0755` `HOME` directories) with `write_cache_file_atomic()` using a staged sibling temp directory (`0600` `create_new` + `rename`). Verified on Android 16 and Android 17.
- **Host `-m` mounts visible inside `--image` chroots (`src/host.rs`):** Bind-mount user 9P mounts into `/mnt/oci` (preserving `:ro` read-only remounts) so `-m` folders remain accessible after entering `--image` containers.
- **Guest JIT budget & cross-vCPU `Module` cache (`src/jit.rs`):** Release `live_instances` in `TaskJitState::drop` when Linux threads exit, raise cumulative JIT budgets for multi-thread Go daemons (`dockerd`, `k3s`), and share a bounded LRU SHA-256 compiled `Module` cache across vCPUs.
- **User-space TCP pacing & fast retransmit (`src/net.rs`, `src/limits.rs`):** Add `RX_FLUSH_HIGH_WATER` backpressure before emitting data frames to prevent silent `FrameQueue` tail drops, add RFC 5681 3-dup-ACK single-segment fast retransmit, switch RTO recovery from Go-Back-N window floods to single-segment retransmission, and tighten `RTO_INITIAL` (250 ms) and watchdog ticks (25 ms).
- **Single-vCPU Docker guest script (`scripts/guest/docker-dind.sh`):** Pre-start `containerd` and poll Unix sockets with pure shell `[ -S ... ]` instead of spawning `docker info` every second, preventing 15s startup timeouts on single-vCPU Android phones.

## [v0.18.0] - 2027-01-01

**Cache management CLI (`cache status` / `cache clear` / `images --clear`), UniFFI Kotlin (Android) & Swift bindings, Material 3 Android Kotlin app, and live `mdBook` documentation site.**

- **Cache inspection & clearing (`unkernel-rs cache` & `images --clear`):** Added `unkernel-rs cache status [--cache-dir DIR] [--json]`, `unkernel-rs cache clear [--distro] [--oci] [--kernel] [--cwasm] [--all] [--dry-run] [--json]` (defaults to clearing downloaded distro + OCI images while preserving compiled `.cwasm` caches and `snapshots/`), and `unkernel-rs images --clear`. Never follows symlinks.
- **UniFFI Kotlin (Android) & Swift bindings (`bindings/uniffi/`):** Added cross-platform UniFFI 0.33 bindings with Freeze-on-Ask `ApprovalDelegate`, `AuditDelegate`, live `fork()`, and portable `KWSNAP1` checkpoints, plus CI/release bundles (#12).
- **Android Kotlin app & quickstarts (`examples/android-kotlin/`):** Added a Material 3 UniFFI Android Kotlin app along with Rust and Swift quickstarts (#13).
- **Live `mdBook` docs site ([njannasch.github.io/unkernel-rs](https://njannasch.github.io/unkernel-rs/)):** Added `docs/` (`examples-cli`, `examples-python`, `examples-rust`, `examples-mobile`, `cli`, `python`, `android-and-mobile`), searchable sidebar navigation, light/dark themes, PyPI `Documentation` URL metadata, synced `TimelineRecorder.get_step` in `__init__.pyi`, and refreshed `llms.txt` / `skills/unkernel-rs/SKILL.md` / `AGENTS.md` (#14).

## [v0.17.2] - 2026-12-31

**Experimental Android & Termux support (CLI binaries + PEP 738 Python wheels) and explicit air-gap defaults documentation (#10).**

- **Precompiled Android CLI binaries (`aarch64-linux-android` & `x86_64-linux-android`):** Added NDK cross-compiled Android CLI archives (API 24+, 16 KiB ELF page alignment for Android 15/16) to GitHub Releases. Verified on Android 16 (API 36, `SELinux=Enforcing`) with Linux 7.x boot, `:cow` 9P workspace mounts, default air-gap isolation, and `--net` allowlisted HTTPS egress — no root required.
- **PEP 738 Android Python wheels (`android_24_arm64_v8a` & `android_24_x86_64`):** Added `cibuildwheel` + `maturin` (`abi3-py39`, `abi3audit --strict` verified) Android wheel publishing to PyPI for Python 3.13+ / Termux environments.
- **Android APK JNI example (`examples/android-app/`):** Added a self-contained Rust `cdylib` + JNI Android app example verified live inside an unprivileged Android 16 (`u:r:untrusted_app:s0`, `targetSdkVersion=36`, 16 KiB aligned) APK (~750 ms warm boot from app-private `.cwasm` cache, `:cow` unified diff, and allowlisted HTTPS).
- **Clearer air-gapped-by-default docs:** Highlighted upfront in both `README.md` and `bindings/python/README.md` that every VM boots air-gapped with zero outbound networking until you explicitly opt in (`--net` / `--allow-host` in the CLI, `net=True` / `allow_hosts=[...]` in Python, or `NetConfig` in Rust), and documented Android / Termux install and `--image` zero-daemon OCI usage.

```bash
# On Android / Termux (no root required) — pull & run an OCI image with explicit opt-in networking:
unkernel-rs exec --net --image alpine:3.21 -- cat /etc/os-release
```

## [v0.17.1] - 2026-12-26

- **Windows fix:** Guard `native_unwind_info(false)` with `#[cfg(not(windows))]` so Wasmtime SEH unwind tables remain enabled on Windows builds.
- **Agent-native docs & examples:** Added `llms.txt`, `skills/unkernel-rs/SKILL.md`, and Python AI-agent recipes (`agent_cow_fork.py`, `tool_use_sandbox.py`).

## [v0.17.0] - 2026-12-26

**Warm-snapshot CLI workflows (`checkpoint` / `--from` / `join`), unified `:cow` diff hunks, 8,192-fid 9P mounts, RNG-reseed guarantees, and JIT/engine parity.**

- **CLI `checkpoint`, `--from FILE`, and `join`:** Added `unkernel-rs checkpoint -o FILE` (`.ukram`, `--uncompressed` `UKRM3`, or `--kwsnap` `KWSNAP1` with `0600` permissions), `--from FILE` on `exec`, `shell`, `serve`, and `wrap-mcp` for ~40 ms warm restores, and `unkernel-rs join --from FILE --port PORT [--tcp]` to bridge stdio directly to a pre-warmed guest `vsock` or loopback TCP server.
- **Unified `:cow` diff hunks:** Added zero-dependency unified patch generation (`Vm::workspace_diff_unified`, Python `vm.workspace_diff_unified()`, `exec --show-diff`, `serve` `diff` with `"unified": true`, and MCP `vm_diff` with `unified: true`).
- **9P fid limit raised (`512` → `8192`):** Mounted host repositories with more than 512 cached lookups no longer fail with `EINVAL`.
- **Guest RNG reseed & JIT/cache improvements:** Verified distinct `/dev/urandom` entropy across forked/restored VMs (with host fallback for custom kernels), disabled OS native unwind tables on Wasmtime's shared `Engine` (`native_unwind_info(false)`) to remove global unwind-table contention on JIT blocks, and aligned `fetch` with `shared_engine()`.
- **Operational DX & Python parity:** Added `unkernel-rs doctor [--json]`, piped non-TTY `shell` mode (`sh -s` exiting on EOF), and `mounts`/`net`/`allow_hosts`/`sinkhole`/`offline`/`vm_timeout_ms` restore overrides on Python `vm.fork()` and `RamSnapshot.restore()`.

## [v0.16.0] - 2026-12-26

**Bidirectional upstream `KWSNAP1` snapshot interoperability, 1-line `vm.fork()`, SMP `atomic.fence` verification, and formal `SECURITY.md`.**

- **Bidirectional `KWSNAP1` snapshots (Node `unkernel` & `wasmkernel` interop):** Added `RamSnapshot::save_kwsnap()`, `to_kwsnap_bytes()`, and `from_kwsnap_bytes()` (Rust) plus `RamSnapshot.save_kwsnap()` (Python), capturing `linux_banner` kernel fingerprints and `devices.vsock` state. `RamSnapshot::load` / `load_with_config` and offline `diff_ram_files()` automatically detect raw and gzip-compressed `KWSNAP1` files alongside `.ukram` (`UKRM1`/`UKRM2`/`UKRM3`), and report an actionable message on zstd-compressed streams.
- **1-line live `vm.fork()`:** Added `Vm::fork()` and `Vm::fork_with_options(RestoreOptions)` in Rust and `vm.fork(offline=..., vm_timeout_ms=...)` in Python to branch any running VM in ~40 ms while guarding against shared mutable `data_disk` corruption.
- **SMP `atomic.fence` sanity check:** `kernel_wait` now counts `Instruction::AtomicFence` during its zero-overhead reencode pass and warns when compiling an SMP kernel (`cpus > 1`) with zero fences (catching upstream Binaryen `wasm-opt -O2` fence-stripping on weakly ordered hosts like `arm64`).
- **Security & packaging polish:** Added `SECURITY.md` documenting the 3-ring threat model and vulnerability reporting, replaced the stub `LICENSE-APACHE` with the full Apache License 2.0 text so GitHub detects `MIT OR Apache-2.0`, and updated Python type stubs (`__init__.pyi`).

## [v0.15.0] - 2026-12-24

**Time-travel debugging & offline RAM forensics for sandboxed Linux VMs — diff live memory without booting a VM or needing KVM.**

- **Bounded live-RAM timelines (`--timeline` / `replay`):** Capture rolling `.ukram` checkpoints with automatic `max_steps` / `max_bytes` budgets, rewind or fork any step in milliseconds, and drive timelines over `serve` NDJSON (`checkpoint`, `rewind`, `timeline`, `timeline_prune`, `diff_ram`).
- **Deterministic 4 KiB RAM diffing (`replay diff-ram`):** Compare any two `.ukram` snapshots offline for dirty page stats, VMI process births/exits, and priority-ranked forensic artifacts (novel ELFs, scripts, env secrets, JSON configs, high-entropy pages, URLs).
- **MCP & Python bindings + hardening:** Added `vm_ram_snapshot` / `vm_diff_ram` MCP tools, Python `TimelineRecorder` / `RamSnapshot.diff()` / `diff_ram_files()`, symlink rejection on timeline loads/prunes, `0600` snapshot permissions, and 16-vCPU offline diff support.

```bash
unkernel-rs serve --timeline ./tl --timeline-max-steps 10 --timeline-max-mb 64
unkernel-rs replay ./tl diff-ram 0 1 --json
```

## [v0.14.0] - 2026-12-23

- **Host-side secret injection & response scrubbing (`--secret`):** Pass `[NAME=]ENV_VAR@host[,host2]` so the guest only sees a random `UK_SECRET_*` placeholder. Real secrets are injected on the host into allowed HTTPS request headers (including `Authorization: Basic` for `git push`), blocked on plaintext HTTP / disallowed hosts / URLs / bodies, and scrubbed length-preservingly from upstream responses.
- **Git worktree hook defense:** Flag writes to `.git/hooks`, `.git/config`, and `.git/index` in the sensitive-path monitor.
- **JIT & vsock hardening:** Reject WebAssembly data segments in `validate_jit_wasm` and enforce `src_cid` matching on guest virtio-vsock frames.

```bash
unkernel-rs exec --secret GITHUB_TOKEN@api.github.com -- sh -c 'wget -qO- --header="Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
```

## [v0.13.1] - 2026-12-21

- **Runtime & I/O hardening:** Tightened TLS inspection, remote cache transport, and snapshot integrity validation.
- **Stricter bounds & JIT checks:** Bounded 9P filesystem, buffer, and parsing limits; improved host locking and error propagation; restricted unsupported WebAssembly table and element ops during JIT validation.

## [v0.13.0] - 2026-12-16

- **Pooled live RAM snapshots:** Added `VmPool::from_ram_snapshot` with offline and timeout `RestoreOptions` overrides (#6).
- **Fast snapshot archives & disk checks:** Added uncompressed `UKRM3` RAM snapshots and data disk identity verification (#7).

## [v0.12.0] - 2026-12-12

- **Custom networking hooks:** Added `NetDeviceFactory` support in `VmConfig` and `RamSnapshot::restore_with_options` (#5).
