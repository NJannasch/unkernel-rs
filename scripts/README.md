# Helper Scripts (`unkernel-rs`)

Ready-to-run host wrapper scripts for common persistent-disk and container setups. All scripts call `unkernel-rs` on your `PATH` (override with `UNKERNEL_BIN=/path/to/unkernel-rs`).

| Script | Purpose | Example |
| --- | --- | --- |
| [`setup-alpine-openrc.sh`](setup-alpine-openrc.sh) | Enable full **OpenRC** on a persistent Alpine `--disk` | `./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear` |
| [`setup-debian-systemd.sh`](setup-debian-systemd.sh) | Switch a persistent Debian `--disk` to real **`systemd`** (PID 1) | `./scripts/setup-debian-systemd.sh ./debian-systemd.img` |
| [`run-podman.sh`](run-podman.sh) | Run daemonless **Podman** (`crun` + native `overlay`, `384 MiB` RAM) | `./scripts/run-podman.sh ./podman.img -- podman run --rm docker.io/library/hello-world` |
| [`run-docker-dind.sh`](run-docker-dind.sh) | Run **Docker Engine** (`docker:27-dind` + `overlay2` + `compose` v2) | `./scripts/run-docker-dind.sh ./docker.img -- docker run --rm hello-world` |

## Using without cloning the repo (Linux / macOS / Termux)

Download any script, inspect it, and run it directly:

```bash
curl -fsSLO https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/setup-alpine-openrc.sh
chmod +x setup-alpine-openrc.sh
./setup-alpine-openrc.sh ./alpine-openrc.img dropbear
```

## Passing your own script file into `unkernel-rs` CLI

You don't need a wrapper to run your own guest scripts — `unkernel-rs exec` supports both `--stdin` piping and read-only folder mounts:

```bash
# Option A: Pipe a local script directly via --stdin
unkernel-rs exec --stdin -- sh < ./my-guest-script.sh

# Option B: Mount a host scripts directory read-only
unkernel-rs exec -m ./my-scripts:/scripts:ro -- sh /scripts/my-guest-script.sh
```

PRs adding helper scripts for additional init systems (such as `runit` or `s6`) or distros are welcome!
