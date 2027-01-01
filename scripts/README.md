# Helper Scripts (`unkernel-rs`)

This folder separates **pure POSIX guest scripts** ([`scripts/guest/`](guest/)) from **host convenience wrappers** (`scripts/*.sh`) with zero duplication — every host wrapper simply pipes its matching `scripts/guest/*.sh` file via `unkernel-rs exec --stdin -- sh`.

## 1. Guest Scripts (`scripts/guest/` — work on every OS via `--stdin`)

Pure POSIX `sh` scripts that run **inside the guest VM**. Pipe them directly from Linux, macOS, Termux, Windows PowerShell, Python, or Rust — or run them inside an interactive `unkernel-rs shell`:

| Guest Script | Purpose | Direct `--stdin` Example |
| --- | --- | --- |
| [`guest/alpine-openrc.sh`](guest/alpine-openrc.sh) | Enable full **OpenRC** on Alpine `--disk` | `unkernel-rs exec --distro alpine --net --disk ./alpine.img -u root -e EXTRA_PKGS=dropbear --stdin -- sh < scripts/guest/alpine-openrc.sh` |
| [`guest/debian-systemd.sh`](guest/debian-systemd.sh) | Switch Debian `--disk` to **`systemd`** (PID 1) | `unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian.img --timeout-ms 240000 -u root --stdin -- sh < scripts/guest/debian-systemd.sh` |
| [`guest/podman.sh`](guest/podman.sh) | Run daemonless **Podman** (`crun` + native `overlay`) | `unkernel-rs exec --image mgoltzsche/podman:minimal --mem 384 --cpus 2 --net --disk ./podman.img --timeout-ms 120000 -u root -e USER_CMD="podman run --rm docker.io/library/hello-world" --stdin -- sh < scripts/guest/podman.sh` |
| [`guest/docker-dind.sh`](guest/docker-dind.sh) | Run **Docker Engine** (`docker:27-dind` + `compose` v2) | `unkernel-rs exec --image docker:27-dind --mem 768 --cpus 2 --net --disk ./docker.img --timeout-ms 180000 -u root -e USER_CMD="docker run --rm hello-world" --stdin -- sh < scripts/guest/docker-dind.sh` |

*(In `guest/podman.sh` and `guest/docker-dind.sh`, if `--disk` is omitted, storage automatically falls back to in-memory `tmpfs`.)*

### Without cloning the repo (Linux / macOS / Termux / Windows PowerShell)

Download a single guest script, inspect it, and pipe it via `--stdin`:

```bash
# Linux / macOS / Termux
curl -fsSLO https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/guest/alpine-openrc.sh
unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root \
  -e EXTRA_PKGS=dropbear --stdin -- sh < ./alpine-openrc.sh
```

```powershell
# Windows PowerShell
Invoke-WebRequest https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/guest/alpine-openrc.sh -OutFile alpine-openrc.sh
Get-Content .\alpine-openrc.sh -Raw | unkernel-rs exec --distro alpine --net --disk .\alpine-openrc.img -u root -e EXTRA_PKGS=dropbear --stdin -- sh
```

## 2. Host Convenience Wrappers (`scripts/*.sh` — for cloned repos on Linux / macOS / Termux)

Short bash wrappers that pass the recommended `--mem`, `--cpus`, `--image`, and `--timeout-ms` flags and pipe `scripts/guest/*.sh` automatically (override binary path with `UNKERNEL_BIN=/path/to/unkernel-rs`):

```bash
./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear
./scripts/setup-debian-systemd.sh ./debian-systemd.img
./scripts/run-podman.sh ./podman.img -- podman run --rm docker.io/library/hello-world
./scripts/run-docker-dind.sh ./docker.img -- docker run --rm hello-world
```

PRs adding guest scripts for additional init systems (such as `runit` or `s6`) or distros are welcome!
