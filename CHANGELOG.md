# Changelog

Notable changes to `unkernel-rs`. Full commit history and compare links are available on [GitHub Releases](https://github.com/NJannasch/unkernel-rs/releases).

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
