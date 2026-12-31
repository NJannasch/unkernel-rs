# `unkernel-rs` Python Bindings Reference

Complete API reference for the `unkernel_rs` Python package (`pip install unkernel-rs`), matching `bindings/python/python/unkernel_rs/__init__.pyi`.

> **Security default:** Every `Vm()` starts **air-gapped** (`net=False`, zero host mounts) until you explicitly pass `net=True`, `allow_hosts=[...]`, `mounts=[...]`, or `data_disk=...`.

## Installation & Supported Platforms

```bash
pip install unkernel-rs
```

Prebuilt `abi3` wheels ship for:
- **Linux:** `x86_64`, `aarch64` (Python 3.9+)
- **macOS:** `arm64` (Python 3.9+)
- **Windows:** `x64` (Python 3.9+)
- **Android (experimental):** `android_24_arm64_v8a`, `android_24_x86_64` (PEP 738 / Python 3.13+)

---

## Module-Level Symbols

| Symbol | Signature | Description |
| --- | --- | --- |
| `DEFAULT_UNKERNEL_VERSION` | `str` | Pinned upstream `unkernel` release version |
| `default_cache_dir()` | `() -> str` | Resolved local artifact cache directory |
| `diff_ram_files(path_a, path_b)` | `(str, str) -> dict[str, Any]` | Offline diff of two `.ukram` or `KWSNAP1` live-RAM snapshots |
| `run_mcp_stdio(...)` | `(***) -> None` | Start the built-in MCP JSON-RPC 2.0 stdio server (backing the `unkernel-mcp` entry point) |

---

## `Vm`

Main handle to a running Linux 7.x micro-VM. Supports Python context managers (`with unkernel_rs.Vm(...) as vm:`).

### Constructor `Vm(...)`

All parameters are keyword-only:

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `memory_mib` | `int` | `128` | Guest RAM in MiB (`48..=2048`) |
| `cpus` | `int` | `1` | Guest virtual CPUs (`1..=16`) |
| `distro` | `Optional[str]` | `"alpine"` | Built-in distro (`"alpine"`, `"debian"`, `"freebsd"`, or `None`) |
| `distro_file` | `Optional[str]` | `None` | Local `.erofs` / `.ext4` distro image path |
| `image` | `Optional[str]` | `None` | Pull & boot a `linux/arm64` OCI/Docker image (e.g. `"python:3.13-alpine"`) |
| `bundle_file` | `Optional[str]` | `None` | Local `unkernel.wasm` bundle path |
| `cache_dir` | `Optional[str]` | `None` | Override artifact cache directory |
| `unkernel_version` | `Optional[str]` | `None` | Override upstream `unkernel` version |
| `offline` | `bool` | `False` | Fail instead of downloading missing artifacts |
| `rebuild_cache` | `bool` | `False` | Force `.cwasm` kernel recompilation |
| `no_disk_cache` | `bool` | `False` | Compile kernel in memory without touching `.cwasm` on disk |
| `jit` | `bool` | `True` | Enable Cranelift `aarch64` guest JIT |
| `mounts` | `Optional[Sequence[str]]` | `None` | 9P mounts (`"HOST_DIR:GUEST_PATH[:ro\|rw\|cow]"`). `:rw` grows dynamically with host storage; `:cow` buffers writes in memory. |
| `data_disk` | `Optional[str]` | `None` | Persistent `ext4` data disk path (`/dev/wdb`; auto-created as a sparse 4 GiB image if missing) |
| `data_disk_ro` | `bool` | `False` | Mount `data_disk` read-only |
| `data_disk_snapshot` | `bool` | `False` | Keep `data_disk` writes in an in-memory COW overlay |
| `net` | `bool` | `False` | Enable outbound user-space networking (private/LAN IPs still blocked) |
| `allow_lan` | `bool` | `False` | Permit private/LAN/loopback outbound IPv4 when `net=True` |
| `allow_hosts` | `Optional[Sequence[str]]` | `None` | Domain/subdomain allowlist (implies `net=True`) |
| `port_forwards` | `Optional[Sequence[str]]` | `None` | Forward host TCP into guest (`"[HOST_IP:]HOST_PORT:GUEST_PORT"`) |
| `vmi_tls` | `bool` | `False` | Zero-MITM SharedMemory TLS decryption & audit events |
| `tls_keylog` | `Optional[str]` | `None` | Path to append Wireshark `SSLKEYLOGFILE` entries |
| `mitm_tls` | `bool` | `False` | Ephemeral per-VM transparent MITM proxy |
| `mitm_insecure_upstream` | `bool` | `False` | Skip upstream cert checks in `mitm_tls` mode |
| `sinkhole` | `bool` | `False` | Zero-egress fake-internet `200 OK` trap |
| `audit` | `bool` | `False` | Enable structured host audit events |
| `audit_file` | `Optional[str]` | `None` | Append audit JSONL events to a file |
| `on_audit` | `Optional[Callable[[dict], Any]]` | `None` | Python callback invoked for each audit event dict |
| `ask_net` | `bool` | `False` | Require approval before outbound TCP connections |
| `ask_fs_write` | `bool` | `False` | Require approval before 9P write mutations |
| `ask_sensitive_read` | `bool` | `False` | Require approval before reading sensitive paths (`.env`, `.ssh/*`, etc.) |
| `freeze_on_ask` | `bool` | `False` | Freeze the guest VM & monotonic clock while awaiting approval |
| `on_approval` | `Optional[Callable[[dict], str \| bool]]` | `None` | Approval handler returning `"allow_once"`, `"allow_always"`, `"deny_once"`, `"deny_always"`, or `bool` |
| `vm_timeout_ms` | `Optional[int]` | `None` | Hard VM wall-clock timeout in ms |
| `time_warp` | `bool` | `False` | Fast-forward idle guest sleeps |
| `sandbox` | `bool` | `False` | Enable Linux Landlock + `PR_SET_NO_NEW_PRIVS` (no-op on Android/non-Linux) |
| `require_sandbox` | `bool` | `False` | Fail closed if Landlock is unavailable |
| `forward_console` | `bool` | `False` | Stream guest kernel console to stderr |
| `tcp_console` | `Optional[str]` | `None` | Bind host TCP port forwarding raw guest console |

### Execution, Mounts & `:cow` Workspace Methods

- `vm.exec(cmd, *, cwd=None, user=None, env=None, stdin=None, timeout_ms=30_000) -> ExecResult`
- `vm.shell(command, *, cwd=None, user=None, env=None, stdin=None, timeout_ms=30_000) -> ExecResult`
- `vm.mount(host_path, guest_path, *, read_only=False) -> None` — Attach a live 9P host mount (`:rw` or `:ro`)
- `vm.mount_cow(host_path, guest_path) -> None` — Attach an in-memory Copy-on-Write 9P mount
- `vm.workspace_diff(guest_path) -> WorkspaceDiff` — List created, modified, and deleted paths in a `:cow` mount
- `vm.workspace_diff_unified(guest_path) -> str` — Standard unified diff (`--- a/...` / `+++ b/...`) for a `:cow` mount
- `vm.diff_all_workspaces() -> list[WorkspaceDiff]` — Diff every `:cow` mount on the VM
- `vm.read_workspace_file(guest_path, rel_path) -> Optional[bytes]` — Read staged file bytes from a `:cow` overlay
- `vm.commit_workspace(guest_path) -> WorkspaceDiff` — Apply staged `:cow` edits atomically to the host directory
- `vm.discard_workspace(guest_path) -> None` — Drop all staged `:cow` edits

### Snapshots, Live `fork()` & Direct Guest Streams

- `vm.snapshot() -> VmSnapshot` — Capture portable disk + `:cow` workspace state (`.uksnap`)
- `vm.ram_snapshot() -> RamSnapshot` — Capture full live-RAM checkpoint (`.ukram` / `KWSNAP1`)
- `vm.fork(*, mounts=None, net=None, allow_lan=None, allow_hosts=None, sinkhole=None, offline=None, vm_timeout_ms=None) -> Vm` — Live ~40 ms clone with freshly reseeded guest RNG
- `vm.connect_tcp(port, *, timeout_ms=5000) -> VsockStream` — Connect directly to guest `127.0.0.1:<port>` (works even when air-gapped)
- `vm.vsock_connect(port, *, timeout_ms=5000) -> VsockStream` — Connect to a guest `AF_VSOCK` listener

### Introspection, Pause/Resume & Lifecycle

- `vm.active_processes() -> list[ProcInfo]` — Live guest process table via SharedMemory VMI
- `vm.current_process() -> Optional[ProcInfo]` — Currently scheduled guest task
- `vm.pause() -> bool` / `vm.resume() -> Optional[int]` / `vm.is_paused: bool`
- `vm.pending_approvals() -> list[dict[str, Any]]` / `vm.resolve_approval(approval_id, decision) -> bool`
- `vm.timings -> BootTimings`, `vm.mitm_ca_pem -> Optional[str]`, `vm.timed_out -> bool`
- `vm.shutdown() -> None` (called automatically on context-manager exit)

---

## Companion Classes

### `ExecResult`
Properties: `stdout: bytes`, `stderr: bytes`, `stdout_text: str`, `stderr_text: str`, `exit_code: Optional[int]`, `signal: Optional[int]`, `pid: int`, `ok: bool`.

### `WorkspaceDiff`
Properties: `guest_path: str`, `created: list[str]`, `modified: list[str]`, `deleted: list[str]`, `is_empty: bool`.

### `ProcInfo` & `BootTimings`
- `ProcInfo`: `pid`, `tgid`, `ppid`, `comm`.
- `BootTimings`: `cpus`, `module_load_ms`, `from_cwasm_cache`, `ready_ms`, `total_boot_ms`, `peak_rss_mib`.

### `VmSnapshot` & `VmPool`
- `VmSnapshot.save(path)` / `VmSnapshot.load(path, *, mounts=None, data_disk=None, bundle_file=None, distro_file=None, image=None, cpus=1, memory_mib=128, kernel_version=None) -> VmSnapshot`
- `snap.branch(*, net=..., allow_hosts=..., sinkhole=..., on_audit=..., on_approval=..., time_warp=...) -> Vm`
- `snap.warm_pool(size=2, ...) -> VmPool`
- `VmPool`: context manager with `acquire() -> Vm`, `available: int`, `target_size: int`, `shutdown() -> None`.

### `RamSnapshot`
- Properties: `memory_bytes: int`, `saved_bytes: int`, `cpus: int`, `kernel_fingerprint: Optional[str]`.
- `save(path)` (`.ukram`), `save_kwsnap(path)` (upstream `KWSNAP1` interop), `RamSnapshot.load(path, ...) -> RamSnapshot`, `restore(*, mounts=None, net=None, allow_lan=None, allow_hosts=None, sinkhole=None, offline=None, vm_timeout_ms=None) -> Vm`, `diff(after) -> dict[str, Any]`.

### `TimelineRecorder`
- `TimelineRecorder(dir, *, max_steps=10, max_bytes=67_108_864, max_metadata_entries=500)`
- `record_step(vm, *, kind="manual", label="", cmd=None, exit_code=None, duration_ms=0, stdout="", stderr="", capture_ram=True) -> dict`
- `steps() -> list[dict]`, `get_step(step: int) -> Optional[dict]`, `stats() -> dict`, `ram_snapshot_path(step) -> str`, `prune(keep_newest) -> list[int]`, `diff_steps(step_a, step_b) -> dict`.

### `VsockStream`
Context manager with `read(max_bytes=4096, *, timeout_ms=None) -> bytes`, `write(data, *, timeout_ms=None) -> int`, `shutdown_write()`, `close()`.

---

## Built-in MCP Server (`unkernel-mcp` / `run_mcp_stdio`)

Installing `unkernel-rs` exposes the `unkernel-mcp` CLI entry point (`python -m unkernel_rs.mcp`), wrapping `run_mcp_stdio(...)`.

`run_mcp_stdio(...)` accepts the same VM keyword arguments (`memory_mib`, `cpus`, `distro`, `distro_file`, `bundle_file`, `cache_dir`, `unkernel_version`, `offline`, `no_disk_cache`, `jit`, `mounts`, `data_disk`, `data_disk_ro`, `data_disk_snapshot`, `net`, `allow_lan`, `allow_hosts`, `port_forwards`, `vmi_tls`, `tls_keylog`, `mitm_tls`, `mitm_insecure_upstream`, `sandbox`, `require_sandbox`) plus `snapshot_dir: Optional[str] = None` (directory for portable MCP snapshots, defaulting to `<cache_dir>/snapshots`).

CLI flags supported by `unkernel-mcp`:
- `--mem <MiB>` (default `128`), `--cpus <N>` (default `1`), `--distro <alpine|debian|none>`, `--bundle <PATH>`, `--no-disk-cache`
- `--mount <HOST:GUEST[:ro|rw|cow]>` (repeatable), `--disk <PATH>`, `--disk-snapshot`, `--snapshot-dir <DIR>`
- `--net`, `--allow-lan`, `--allow-host <DOMAIN>` (repeatable), `-p, --publish <[HOST_IP:]HOST_PORT:GUEST_PORT>` (repeatable), `--vmi-tls`, `--sandbox`

```bash
unkernel-mcp --mount .:/work:cow --allow-host pypi.org --snapshot-dir ./snaps
```
