# `unkernel-rs` CLI Reference

Complete command, flag, environment variable, and storage reference for the `unkernel-rs` CLI (binary crate `unkernel-rs`).

> **Security default:** Every VM boots **air-gapped** (zero outbound network access, no host paths mounted) until you explicitly opt in via `--net`, `--allow-host`, `--mount`, or `--disk`.

## Commands Overview

| Command | Summary |
| --- | --- |
| `unkernel-rs exec [VM_FLAGS] [EXEC_FLAGS] -- <CMD...>` | Boot a disposable VM, run one command, and exit with its status code |
| `unkernel-rs shell [VM_FLAGS] [-u USER] [-w CWD]` | Boot Linux and attach an interactive PTY shell |
| `unkernel-rs fetch [VM_FLAGS]` | Download, SHA-256 verify, and AOT-compile kernel & distro artifacts |
| `unkernel-rs images [--cache-dir DIR] [--clear] [--dry-run] [--json]` | List locally cached distro images, or clear cached distro + OCI images |
| `unkernel-rs cache status [--cache-dir DIR] [--json]` | Inspect cache disk usage by category (`distro`, `oci`, `kernel`, `cwasm`) |
| `unkernel-rs cache clear [FLAGS]` | Clear downloaded images (`distro` + `oci` by default) or all managed cache buckets |
| `unkernel-rs doctor [--cache-dir DIR] [--json]` | Check host readiness, artifact cache, and Landlock ABI |
| `unkernel-rs checkpoint [VM_FLAGS] -o <PATH> [FLAGS] [-- CMD...]` | Boot, optionally warm up, and save a live-RAM checkpoint (`.ukram` or `KWSNAP1`) |
| `unkernel-rs join [VM_FLAGS] --from <SNAP> --port <PORT> [--tcp]` | Restore a checkpoint and bridge host stdio to a guest vsock or loopback TCP port |
| `unkernel-rs serve [VM_FLAGS]` | Long-lived NDJSON stdin/stdout sandbox daemon for AI agents |
| `unkernel-rs mcp [VM_FLAGS] [--snapshot-dir DIR]` | Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio |
| `unkernel-rs wrap-mcp [VM_FLAGS] [FLAGS] -- <MCP_CMD...>` | Sandbox any third-party stdio MCP server inside an isolated VM |
| `unkernel-rs audit-pkg [VM_FLAGS] [FLAGS] [PACKAGE]` | Detonate and audit a package install (`npm`, `pip`, `apk`, or `custom`) |
| `unkernel-rs bench [VM_FLAGS] [--json]` | Run reproducible startup, exec latency, peak RSS, and JIT benchmarks |
| `unkernel-rs lab [VM_FLAGS] [FLAGS]` | Boot a multi-VM Linux network lab on an in-process virtual L2 Ethernet switch |
| `unkernel-rs replay <DIR> <list\|inspect\|fork\|prune\|diff-ram>` | Inspect, fork, prune, or offline-diff recorded `--timeline` checkpoints |

---

## Common VM Flags (`VM_FLAGS`)

Shared across `exec`, `shell`, `fetch`, `checkpoint`, `join`, `serve`, `mcp`, `wrap-mcp`, `audit-pkg`, `bench`, `lab`, and `replay <DIR> fork`.

### Compute, Images & Artifacts

| Flag | Default | Description |
| --- | --- | --- |
| `--mem <MiB>` | `128` | Guest Linux RAM in MiB (`48..=2048`) |
| `--cpus <N>` | `1` | Guest virtual CPUs (`1..=16`) |
| `--distro <NAME>` | `alpine` | Built-in distro image (`alpine`, `debian`, `freebsd`, or `none`) |
| `--distro-file <PATH>` | — | Explicit path to a local `.erofs` / `.ext4` distro image |
| `--image <REF>` | — | Pull & run a `linux/arm64` OCI/Docker image over HTTPS without Docker (e.g. `alpine:3.21`, `python:3.13-alpine`) |
| `--bundle <PATH>` | — | Explicit path to a local `unkernel.wasm` bundle |
| `--cache-dir <DIR>` | OS cache dir | Override the artifact cache root |
| `--unkernel-version <VER>` | pinned default | Upstream `unkernel` release version to fetch/verify |
| `--offline` | `false` | Never access the network; fail if required artifacts are not cached |
| `--rebuild-cache` | `false` | Force recompilation of the AOT `.cwasm` kernel |
| `--no-disk-cache` | `false` | Compile kernel in memory without reading or writing `.cwasm` on disk |
| `--no-jit` | `false` | Disable Cranelift guest `aarch64` JIT (interpreter only) |

### Storage, Mounts & Dynamic Space

| Flag | Default | Description |
| --- | --- | --- |
| `-m, --mount <SPEC>` | — | Mount host directory via 9P2000.L: `HOST_DIR:GUEST_PATH[:ro\|rw\|cow]` (repeatable). `:rw` grows dynamically with host free space; `:cow` keeps writes in memory until committed. |
| `--disk <PATH>` *(alias `--data`)* | — | Attach a persistent `ext4` data/overlay disk (`/dev/wdb`). Auto-created as a **sparse 4 GiB** file if missing (consumes only written blocks on sparse-supporting filesystems such as Linux/Termux `ext4` / `f2fs`). Grow offline with `truncate -s 8G <path>` (`kwbox growfs` expands `/data` on next boot; see [Advanced Recipes](recipes.md#4-growing-a-persistent---disk-past-4-gib)). |
| `--disk-ro` | `false` | Attach `--disk` read-only |
| `--disk-snapshot` | `false` | Keep writes to `--disk` in an in-memory COW overlay without mutating the host image |

### Networking, Port Forwarding, TLS & Secrets

| Flag | Default | Description |
| --- | --- | --- |
| `--net` | `false` | Enable user-space outbound networking (DHCP + DNS + TCP NAT; private/LAN/loopback ranges remain blocked) |
| `--allow-host <DOMAIN>` | — | Restrict outbound DNS & TCP to allowed domain/subdomain(s) (repeatable; implies `--net`) |
| `--allow-lan` | `false` | Allow outbound connections to private/LAN/loopback IPv4 ranges when `--net` is enabled (also aliases SLiRP gateway `10.0.2.2` to host `127.0.0.1`, useful for Termux-X11 / host X11; see [Advanced Recipes](recipes.md#3-gui-apps--desktops-direct-x11--termux-x11-vs-vnc)) |
| `-p, --publish <SPEC>` | — | Forward host TCP port into guest: `[HOST_IP:]HOST_PORT:GUEST_PORT` (defaults to `127.0.0.1`; keeps outbound egress blocked unless `--net` is also set) |
| `--vmi-tls` | `false` | Zero-touch SharedMemory TLS key extraction & HTTPS plaintext auditing (implies `--net`) |
| `--tls-keylog <PATH>` | — | Append Wireshark `SSLKEYLOGFILE` entries from `--vmi-tls` to a host file |
| `--mitm-tls` | `false` | Transparent host TLS MITM proxy with an ephemeral per-VM lab Root CA (implies `--net`) |
| `--mitm-insecure-upstream` | `false` | Skip upstream TLS cert verification in `--mitm-tls` mode (for self-signed lab servers) |
| `--secret <SPEC>` | — | Host-side secret injection: `[NAME=]ENV_VAR@host[,host2]` (guest sees placeholder only; implies `--mitm-tls` & `--net`) |
| `--sinkhole` | `false` | Zero-egress fake-internet `200 OK` sinkhole (answers all DNS/HTTP/HTTPS locally while auditing payloads) |

### Isolation, Auditing, Approvals & Time-Travel

| Flag | Default | Description |
| --- | --- | --- |
| `--vm-timeout-ms <MS>` | — | Hard VM wall-clock timeout via Wasmtime epoch interruption |
| `--time-warp` | `false` | Fast-forward idle guest `sleep()` / `nanosleep()` calls |
| `--sandbox` | `false` | Enable outer Linux Landlock + `PR_SET_NO_NEW_PRIVS` self-sandboxing (no-op on Android/non-Linux) |
| `--require-sandbox` | `false` | Fail closed if the host kernel lacks Landlock support |
| `--console` | `false` | Forward raw guest Linux kernel `dmesg`/console output to host stderr |
| `--audit` | `false` | Stream structured JSONL audit telemetry (`stderr` in `exec`/`shell`, `stdout` in `serve`) |
| `--audit-file <PATH>` | — | Append JSONL audit events to a host file (pre-opened before Landlock) |
| `--ask-net` | `false` | Require host approval before outbound TCP connections (implies `--net`) |
| `--ask-fs-write` | `false` | Require host approval before mutating files on mounted 9P directories |
| `--ask-sensitive` | `false` | Require host approval before reading sensitive paths (`.env`, `.npmrc`, `.ssh/*`, etc.) on 9P mounts |
| `--freeze-on-ask` | `false` | Freeze the entire guest VM & clock while awaiting approval |
| `--tcp-console <ADDR>` | — | Bind host TCP port (e.g. `127.0.0.1:2323`) forwarding raw guest console stdin/stdout |
| `--timeline <DIR>` | — | Record bounded live-RAM checkpoints into `DIR` for `replay` |
| `--timeline-max-steps <N>` | `10` | Max `.ukram` snapshots retained in `--timeline` |
| `--timeline-max-mb <MiB>` | `64` | Max disk budget (MiB) for `.ukram` snapshots in `--timeline` |
| `--from <PATH>` | — | Restore from a saved `.ukram` or upstream `KWSNAP1` checkpoint instead of cold booting |

---

## Subcommand-Specific Flags

### `exec`
- `-u, --user <USER>` — Guest user or UID (default `"user"`; `"root"` gives isolated guest root)
- `-w, --cwd <PATH>` — Guest working directory
- `-e, --env <KEY=VAL>` — Environment variable (repeatable)
- `--timeout-ms <MS>` — Per-command timeout (default `30000`)
- `--stdin` — Pipe host stdin into the guest command (e.g. `unkernel-rs exec --stdin -- sh < ./my-script.sh`)
- `--json` — Emit structured JSON result instead of raw stdout/stderr
- `--show-diff` — Print created/modified/deleted file diffs for `:cow` mounts after exit
- `--commit-cow` — Commit `:cow` changes back to the host only if exit code is `0`
- `-- <CMD...>` — Required program and arguments

### `shell`
- `-u, --user <USER>` — Guest user or UID (default `"user"`)
- `-w, --cwd <PATH>` — Guest working directory

### `cache` & `images`
- `unkernel-rs cache status [--cache-dir DIR] [--json]` — Prints counts and MiB totals for `distro`, `oci`, `kernel`, and `cwasm`.
- `unkernel-rs cache clear [--cache-dir DIR] [--distro] [--oci] [--kernel] [--cwasm] [--all] [--dry-run] [--json]`
  - With **no category flags**, clears **downloaded images** (`distro` + `oci`) while keeping compiled kernels intact.
  - `--all` clears `distro`, `oci`, `kernel`, and `cwasm`. Never deletes `snapshots/` or unrecognized files, and never follows symlinks.
- `unkernel-rs images [--cache-dir DIR] [--clear] [--dry-run] [--json]` — Lists cached distro images, or clears cached distro + OCI images when `--clear` is passed.

### `checkpoint` & `join`
- `checkpoint`: `-o, --output <PATH>`, `--kwsnap` (upstream `KWSNAP1` format), `--uncompressed` (fast `UKRM3` `.ukram`), `-u, --user`, `-w, --cwd`, `--stdin`, `--timeout-ms <MS>` (default `120000`), `--json`, optional `[-- CMD...]`.
- `join`: `--from <SNAP>` (from `VM_FLAGS`), `--port <PORT>`, `--tcp` (guest `127.0.0.1:<PORT>` instead of raw vsock), `--timeout-ms <MS>` (default `5000`).

### `serve` (NDJSON Protocol)
Reads one JSON request object per line on `stdin` and writes JSON responses on `stdout`. Request fields:
- Execution: `id`, `cmd` (shell) or `program` + `args`, `cwd`, `user`, `env`, `input`, `timeout_ms`
- Lifecycle & VMI: `shutdown`, `pause`, `resume`, `pending`, `procs`, `approve` + `decision`
- `:cow` workspaces: `diff` (+ `unified`), `discard`, `commit`
- Snapshots & timeline: `snapshot`, `restore`, `checkpoint`, `rewind`, `timeline`, `timeline_prune` (+ `timeline_keep`), `diff_ram` (`[step_a, step_b]`)

### `mcp` & `wrap-mcp`
- `mcp`: `--snapshot-dir <DIR>` (defaults to `<cache-dir>/snapshots`). Exposes 12 MCP tools over stdio JSON-RPC 2.0: `vm_exec`, `vm_snapshot`, `vm_save_snapshot`, `vm_load_snapshot`, `vm_branch_exec`, `vm_diff`, `vm_read_file`, `vm_commit`, `vm_discard`, `vm_ram_snapshot`, `vm_diff_ram`, and `vm_inspect`.
- `wrap-mcp`: `--setup <SHELL_CMD>`, `-u, --user`, `-w, --cwd`, `-e, --env`, `-- <MCP_CMD...>`.

### `audit-pkg`
- `--ecosystem <npm|pip|apk|custom>` (default `custom`), optional `[PACKAGE]`, `--cmd <SHELL_CMD>`, `--json` (exits `2` on suspicious findings, `1` on command error, `0` clean).

### `lab`
- `--nodes <N>` (default `2`), `--node <NAME>` (repeatable), `--pcap <PATH>`, `--run <STEP>` (`node:cmd`, `cut:node`, `reconnect:node`, `drop:node:pct`, `delay:node:ms`, `stats`, `macs`), `--json`.

### `replay <DIR>`
- `list` — List steps and disk usage vs. budget
- `inspect <STEP> [--json]` — Show forensic metadata for one step
- `fork <STEP> [VM_FLAGS] [-- CMD...]` — Restore step's live RAM and run a command or shell
- `prune [--keep N]` — Prune `.ukram` blobs (default `--keep 0`) while keeping `timeline.jsonl`
- `diff-ram <STEP_A> <STEP_B> [--json]` — Offline 4 KiB page, process, and artifact diff

---

## Environment Variables & Cache Layout

| Variable | Effect |
| --- | --- |
| `UNKERNEL_RS_CACHE_DIR` | Primary cache root override (falls back to `$XDG_CACHE_HOME/unkernel-rs`, `~/.cache/unkernel-rs`, or `%LOCALAPPDATA%\unkernel-rs\cache`) |
| `UNKERNEL_CACHE_DIR` | Secondary read-only fallback root for upstream `unkernel` distro images |
| `UNKERNEL_RS_ARTIFACT_BASE_URL` | Optional HTTPS (or loopback HTTP) mirror override; pinned SHA-256 verification still applies |

Managed subdirectories under `cache_dir`:
- `v<version>/`: `unkernel.wasm`, `alpine.erofs`, `debian.erofs`, HMAC-signed `*.cwasm`
- `freebsd/`: `freebsd.wasm`, `freebsd-minimal.uzip`, `*.cwasm`
- `oci-v2/`: authenticated OCI `*.recipe` manifests and SHA-256 verified `*.blob` layers
- `snapshots/`: user/MCP snapshots (never deleted by `cache clear`)
