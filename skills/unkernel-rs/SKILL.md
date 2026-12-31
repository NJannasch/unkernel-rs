---
name: unkernel-rs
description: Run untrusted Linux commands, AI-agent code execution, Copy-on-Write (:cow) draft edits, ~40 ms live-RAM vm.fork() branching, and sandboxed MCP servers using unkernel-rs (Linux 7.x on Wasmtime with zero Docker, zero KVM, and zero root). Use whenever executing untrusted scripts/packages, previewing file edits safely before committing, running Docker/OCI images without a daemon, or wrapping third-party MCP servers.
---

# Using `unkernel-rs` Safely and Effectively

`unkernel-rs` boots a real Linux 7.x micro-VM inside Wasmtime across Linux, macOS, Windows, and Android (experimental) with **zero Docker, zero KVM, and zero root**.

Full reference docs live in [`docs/index.md`](../../docs/index.md):
- [`docs/cli.md`](../../docs/cli.md) — every CLI subcommand, flag, NDJSON `serve` field, MCP tool, and cache/storage rule
- [`docs/python.md`](../../docs/python.md) — complete `import unkernel_rs` Python API and `unkernel-mcp`
- [`docs/android-and-mobile.md`](../../docs/android-and-mobile.md) — Termux CLI, PEP 738 Python wheels, and UniFFI Kotlin/Swift bindings

## 1. Check Readiness First

Always verify host cache and sandbox availability with structured JSON output before running offline or CI workflows:

```bash
unkernel-rs doctor --json
```

If `ready_offline` is `false`, run `unkernel-rs fetch` once to download and SHA-256-verify the pinned kernel and Alpine rootfs.

To inspect or reclaim disk space (especially on Android/Termux):

```bash
unkernel-rs cache status
unkernel-rs cache clear --dry-run   # previews downloaded distro + OCI images to remove
unkernel-rs cache clear             # removes distro + OCI images; preserves compiled .cwasm & snapshots/
unkernel-rs cache clear --all       # also clears kernel bundles and .cwasm caches (still preserves snapshots/)
```

When booting Debian (`--distro debian`) or running package managers/heavier tools, raise guest RAM above the 128 MiB default (e.g. `--mem 512`) and use `--timeout-ms` on long `exec` commands. For dynamic persistent storage, `--disk <path>` creates a sparse 4 GiB `ext4` image on sparse-supporting filesystems, and `-m HOST:GUEST:rw` grows with host free space.

## 2. Default to Safe Draft-Mode (`:cow`) + Air-Gapped Execution

Never mount host directories `:rw` unless explicitly required. Use `:cow` so every guest write stays in memory until reviewed via unified diff hunks and explicitly committed:

```bash
# Inspect staged edits as unified diff hunks without touching ./repo
unkernel-rs exec --sandbox -m ./repo:/work:cow --show-diff -- sh -c 'python3 /work/fix.py'

# Commit automatically only when the command succeeds (exit 0)
unkernel-rs exec --sandbox -m ./repo:/work:cow --commit-cow -- sh -c 'python3 /work/fix.py && pytest /work'
```

Use `--json` on `exec` when parsing stdout, exit code, timings, `workspace_diffs`, and `workspace_patches` programmatically.

## 3. Use Warm Checkpoints (`checkpoint` / `--from`) & `vm.fork()` for Fast Loops

Cold boots take ~185–315 ms. When running multiple agent steps or candidate fixes against the same base environment:

- **CLI:** Save once with `unkernel-rs checkpoint -o warm.ukram -- <setup>`, then restore in ~40 ms via `unkernel-rs exec --from warm.ukram -- <cmd>` (also supported on `serve`, `shell`, `wrap-mcp`, and `join --from warm.ukram --port 900`).
- **Python:** Use `with vm.fork(mounts=["./repo:/work:cow"]) as branch:` to branch a running VM in one line (guest `/dev/urandom` is freshly reseeded per clone), inspect `branch.workspace_diff_unified("/work")`, and call `branch.commit_workspace("/work")` only on the winning branch.
- **Cross-host interop:** Save `.kwsnap` (`--kwsnap` or `ram.save_kwsnap(...)`) when exchanging snapshots with Node `unkernel` or `wasmkernel`; `RamSnapshot.load()` and `--from` auto-detect `.ukram` and `KWSNAP1`.

## 4. Network & Secret Hygiene

- **Air-gapped by default:** Do not enable `--net` unless external access is needed.
- **Domain allowlisting:** Use `--net --allow-host registry.npmjs.org` (enforces DNS + TLS SNI / HTTP `Host` matching and blocks LAN/SSRF).
- **Never pass real API keys in guest `--env`:** Use `--secret GITHUB_TOKEN@api.github.com` so the guest only sees an opaque `UK_SECRET_*` placeholder while the host injects the real value strictly on allowed HTTPS hosts and scrubs it from responses.
- **Untrusted URLs/malware:** Use `--sinkhole --time-warp --audit` to trap all HTTP/HTTPS locally with `200 OK` and zero egress.
- **Third-party MCP servers:** Wrap `npx`/`uvx` servers with `unkernel-rs wrap-mcp --mount ./repo:/work:cow --allow-host <host> -- <cmd>`.
- **Built-in MCP server (`unkernel-rs mcp` / `unkernel-mcp`):** Exposes `vm_exec`, `vm_snapshot`, `vm_save_snapshot`, `vm_load_snapshot`, `vm_branch_exec`, `vm_diff`, `vm_read_file`, `vm_commit`, `vm_discard`, `vm_ram_snapshot`, `vm_diff_ram`, and `vm_inspect`.

## 5. When NOT to Use `unkernel-rs`

Guest userspace executes `aarch64` binaries via Cranelift JIT. Do **not** use `unkernel-rs` for heavy native builds (large `cargo build`, webpack bundles, C++ compiles) or GPU compute — use native OS sandboxing (Landlock / `pkgjail`) or `/dev/kvm` microVMs for compute-heavy builds.

## 6. Keeping Repo Docs & This Skill in Sync

When adding or modifying CLI subcommands/flags (`src/main.rs`), MCP tools (`src/mcp.rs`), Python bindings (`bindings/python/`), or UniFFI Kotlin/Swift APIs (`bindings/uniffi/`), update `docs/cli.md`, `docs/python.md`, `docs/android-and-mobile.md`, `llms.txt`, and this `SKILL.md` in the same PR.
