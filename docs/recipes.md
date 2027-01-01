# Advanced Recipes & Cookbook

Copy-pasteable recipes for running **containers (`podman` / `dockerd`)**, **init systems (OpenRC / `sysv-rc` / `systemd`)**, **GUI apps (Termux-X11 / X11 / VNC)**, and **larger persistent disks** inside `unkernel-rs`.

Every recipe below starts with a short **"Which option should I pick?"** table. Expand only the sections and languages you need.

> **Air-gapped by default:** Every VM starts with zero outbound network access and zero host mounts. Networked recipes below opt in explicitly with `--net` (and `--allow-lan` only when connecting back to host `127.0.0.1`).

<details>
<summary><strong>How to run helper scripts (or your own scripts) with <code>unkernel-rs exec</code></strong></summary>

The repository separates **pure POSIX guest scripts** ([`scripts/guest/`](https://github.com/NJannasch/unkernel-rs/tree/main/scripts/guest)) from **host convenience wrappers** ([`scripts/*.sh`](https://github.com/NJannasch/unkernel-rs/tree/main/scripts)) with zero duplication:

1. **Pipe any self-contained guest script via `--stdin -- sh -s <args>` (works on Linux, macOS, Termux, and Windows — runs *inside* the sandbox, never on your host):**

```bash
# One-liner without cloning the repo (pass extra packages/commands after `sh -s`)
curl -fsSL https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/guest/alpine-openrc.sh \
  | unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root --stdin -- sh -s dropbear
```

```powershell
# Windows PowerShell
(Invoke-WebRequest https://raw.githubusercontent.com/NJannasch/unkernel-rs/main/scripts/guest/alpine-openrc.sh).Content `
  | unkernel-rs exec --distro alpine --net --disk .\alpine-openrc.img -u root --stdin -- sh -s dropbear
```

*(Prefer inspecting first? Save with `curl -fsSLO ...` and pipe with `--stdin -- sh -s dropbear < ./alpine-openrc.sh`.)*

2. **Use the host wrappers in a cloned repo** (auto-sets `--mem`, `--cpus`, `--image`, and pipes `scripts/guest/*.sh`):

```bash
./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear
```

*(Override the binary path with `UNKERNEL_BIN=/path/to/unkernel-rs` if it isn't on `PATH`.)*

3. **Pass your own local script** either via `--stdin` or a read-only `-m` mount:

```bash
unkernel-rs exec --stdin -- sh < ./my-guest-script.sh
unkernel-rs exec -m ./my-scripts:/scripts:ro -- sh /scripts/my-guest-script.sh
```

</details>

---

## 1. Running Containers Inside the VM (`--image` vs. Podman vs. Docker)

Because `unkernel` runs a real Linux 7.x kernel with `overlay`, `cgroup2`, `nf_tables`, `bridge`, and full Linux namespaces, you can run OCI images directly or even run **Podman** and **Docker Engine (`dockerd`)** inside the VM — with zero host root, zero KVM, and zero host Docker daemon (including on unrooted Android / Termux).

**Which option should I pick?**

| What you want | Recommended path | Min RAM | Tradeoffs |
| --- | --- | --- | --- |
| Run a single `linux/arm64` container image | Built-in `--image <ref>` | `128 MiB` | **Fastest:** pulls on the host in native Rust, zero daemon overhead |
| `build` & `run` containers in tight RAM (phones, small VMs) | **Podman** (daemonless, `crun` + native `overlay`) | `384 MiB` | Only ~19 MiB idle RAM; no background daemon |
| `docker compose` v2, BuildKit, or `/run/docker.sock` | **Docker Engine** (`--image docker:27-dind`) | `768 MiB` | Official Docker Hub image with `dockerd`, `buildx`, and `docker compose` bundled |

> **Why the `mount` lines are needed in `--image` recipes:** `--image` mounts the container rootfs over 9P2000.L, which does not support Unix domain sockets (`AF_UNIX`) or container storage `mmap` databases. Mounting `tmpfs` on `/run` + `/tmp` (and `/var/tmp` for Podman builds) plus an ext4 `--disk` (or `tmpfs`) on `/var/lib/docker` or `/var/lib/containers` gives containers fast native Linux storage.

### Docker Engine (`dockerd`, `docker build`, `docker compose`)

Runs real `dockerd` + `containerd` + `runc` + `overlay2` + `nf_tables` + bridge DNS inside the VM using the official `docker:27-dind` image.

<details>
<summary><strong>CLI &amp; Termux (Android, no root)</strong> — <code>docker run</code>, <code>docker build</code>, and <code>docker compose</code></summary>

**One-liner via `--stdin`:** [`scripts/guest/docker-dind.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/guest/docker-dind.sh) (or host wrapper [`scripts/run-docker-dind.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/run-docker-dind.sh))

```bash
# Works on Linux, macOS, Termux, and Windows (PowerShell: Get-Content ... -Raw | ...)
unkernel-rs exec --image docker:27-dind --mem 768 --cpus 2 --net --disk ./docker.img \
  --timeout-ms 180000 -u root -e USER_CMD="docker run --rm hello-world" \
  --stdin -- sh < scripts/guest/docker-dind.sh

# Or in a cloned repo:
./scripts/run-docker-dind.sh ./docker.img -- docker run --rm hello-world
```

Or run the full `docker run` + `docker build` + `docker compose` sequence inline:

```bash
# Boots official docker:27-dind with persistent ext4 storage for /var/lib/docker
unkernel-rs exec --image docker:27-dind --mem 768 --cpus 2 --net --disk ./docker.img \
  --timeout-ms 180000 -u root -- sh -c '
mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup
mount /dev/wdb /var/lib/docker

dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
for i in $(seq 1 25); do
  docker -H unix:///run/docker.sock info >/dev/null 2>&1 && break
  sleep 1
done

export DOCKER_HOST=unix:///run/docker.sock

# 1. Pull & run a container
docker run --rm hello-world

# 2. Build an image with BuildKit
mkdir -p /tmp/demo
printf "FROM busybox:latest\nRUN echo built-in-wasm > /hi.txt\nCMD [\"cat\",\"/hi.txt\"]\n" > /tmp/demo/Dockerfile
docker build -t wasm-demo /tmp/demo
docker run --rm wasm-demo

# 3. Multi-container Docker Compose with bridge DNS
cat > /tmp/demo/compose.yml <<EOF
services:
  web:
    image: busybox:latest
    command: ["sh", "-c", "mkdir -p /w && echo ok-from-compose > /w/index.html && httpd -f -p 8080 -h /w"]
  probe:
    image: busybox:latest
    depends_on: [web]
    command: ["sh", "-c", "sleep 1 && wget -qO- http://web:8080/"]
EOF
docker compose -f /tmp/demo/compose.yml up --abort-on-container-exit --exit-code-from probe
docker compose -f /tmp/demo/compose.yml down

kill $DPID 2>/dev/null; wait $DPID 2>/dev/null || true
'
```

</details>

<details>
<summary><strong>Python</strong> (<code>import unkernel_rs</code>)</summary>

```python
import unkernel_rs

DOCKER_SCRIPT = """
mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup && mount /dev/wdb /var/lib/docker

dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
for i in $(seq 1 25); do
  docker -H unix:///run/docker.sock info >/dev/null 2>&1 && break
  sleep 1
done

DOCKER_HOST=unix:///run/docker.sock docker run --rm hello-world
kill $DPID 2>/dev/null; wait $DPID 2>/dev/null || true
"""

with unkernel_rs.Vm(
    image="docker:27-dind",
    memory_mib=768,
    cpus=2,
    net=True,
    data_disk="docker.img",
) as vm:
    res = vm.shell(DOCKER_SCRIPT, user="root", timeout_ms=120_000)
    print(res.stdout_text)
```

</details>

<details>
<summary><strong>Rust</strong> (<code>unkernel_rs::Vm</code>)</summary>

```rust
use std::path::PathBuf;
use std::time::Duration;
use unkernel_rs::{ExecOptions, NetConfig, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    let vm = Vm::boot(VmConfig {
        image: Some("docker:27-dind".into()),
        memory_mib: 768,
        cpus: 2,
        data_disk: Some(PathBuf::from("docker.img")),
        net: NetConfig {
            enabled: true,
            ..NetConfig::default()
        },
        ..VmConfig::default()
    })?;

    let mut opts = ExecOptions::shell(
        r#"
mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup && mount /dev/wdb /var/lib/docker

dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
for i in $(seq 1 25); do
  docker -H unix:///run/docker.sock info >/dev/null 2>&1 && break
  sleep 1
done

DOCKER_HOST=unix:///run/docker.sock docker run --rm hello-world
kill $DPID 2>/dev/null; wait $DPID 2>/dev/null || true
"#,
    );
    opts.user = Some("root".into());
    opts.timeout = Some(Duration::from_secs(120));

    println!("{}", vm.exec(&opts)?.stdout_lossy());
    Ok(())
}
```

</details>

<details>
<summary><strong>Kotlin (Android APK via UniFFI)</strong> — uses in-memory <code>tmpfs</code> for <code>/var/lib/docker</code></summary>

UniFFI `VmOptions` does not currently expose `dataDisk`, so `docker:27-dind` uses `overlay2` on `tmpfs` `/var/lib/docker`:

```kotlin
import dev.unkernel.uniffi.*

val opts = defaultVmOptions().copy(
    memoryMib = 768u,
    cpus = 2u,
    image = "docker:27-dind",
    homeDir = homeDir.absolutePath,
    net = true,
)

val vm = UnkernelVm.boot(opts, null, null)
try {
    val script = """
        mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
        mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp
        mount -t cgroup2 none /sys/fs/cgroup && mount -t tmpfs tmpfs /var/lib/docker
        dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
        DPID=$!
        for i in $(seq 1 25); do docker -H unix:///run/docker.sock info >/dev/null 2>&1 && break; sleep 1; done
        DOCKER_HOST=unix:///run/docker.sock docker run --rm hello-world
        kill $DPID 2>/dev/null; wait $DPID 2>/dev/null || true
    """.trimIndent()
    println(vm.shell(script, "root", 120_000u).stdoutText)
} finally {
    vm.shutdown()
    vm.close()
}
```

</details>

<details>
<summary><strong>Swift (macOS / iOS via UniFFI)</strong> — uses in-memory <code>tmpfs</code> for <code>/var/lib/docker</code></summary>

```swift
import Unkernel

var opts = defaultVmOptions()
opts.memoryMib = 768
opts.cpus = 2
opts.image = "docker:27-dind"
opts.net = true

let vm = try UnkernelVm.boot(options: opts, approval: nil, audit: nil)
defer { vm.shutdown() }

let script = """
mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup && mount -t tmpfs tmpfs /var/lib/docker
dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
for i in $(seq 1 25); do docker -H unix:///run/docker.sock info >/dev/null 2>&1 && break; sleep 1; done
DOCKER_HOST=unix:///run/docker.sock docker run --rm hello-world
kill $DPID 2>/dev/null; wait $DPID 2>/dev/null || true
"""
let res = try vm.shell(script: script, user: "root", timeoutMs: 120_000)
print(res.stdoutText)
```

</details>

### Daemonless Podman (`podman run` & `podman build` in `384 MiB` RAM)

Podman runs without a background daemon using the C runtime `crun` and native kernel `overlay` (~19 MiB idle RAM inside a `384 MiB` VM).

> **Image note:** The examples below use `mgoltzsche/podman:minimal` (a lightweight ~32 MB Alpine-based community image) so `--image` pulls quickly on the host. If you prefer strictly official distro packages, you can also attach a `--disk` to `--distro alpine` and run `apk add --no-cache podman crun netavark aardvark-dns` once (slower first-time download over guest SLiRP).

<details>
<summary><strong>CLI &amp; Termux (Android, no root)</strong> — <code>podman run</code> &amp; <code>podman build</code></summary>

**One-liner via `--stdin`:** [`scripts/guest/podman.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/guest/podman.sh) (or host wrapper [`scripts/run-podman.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/run-podman.sh))

```bash
unkernel-rs exec --image mgoltzsche/podman:minimal --mem 384 --cpus 2 --net --disk ./podman.img \
  --timeout-ms 120000 -u root -e USER_CMD="podman run --rm docker.io/library/hello-world" \
  --stdin -- sh < scripts/guest/podman.sh

# Or in a cloned repo:
./scripts/run-podman.sh ./podman.img -- podman run --rm docker.io/library/hello-world
```

Or run `podman run` + `podman build` inline:

```bash
unkernel-rs exec --image mgoltzsche/podman:minimal --mem 384 --cpus 2 --net --disk ./podman.img \
  --timeout-ms 120000 -u root -- sh -c '
mkdir -p /run /tmp /var/tmp /var/lib/containers /sys/fs/cgroup /root
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var/tmp
mount -t cgroup2 none /sys/fs/cgroup
mount /dev/wdb /var/lib/containers

# Use native kernel overlay instead of fuse-overlayfs
export HOME=/root TMPDIR=/tmp CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf
cat > /etc/containers/storage.conf <<EOF
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
EOF

# 1. Run a container
podman run --rm docker.io/library/hello-world

# 2. Build and run a Containerfile
mkdir -p /tmp/pdemo
printf "FROM docker.io/library/busybox:latest\nRUN echo built-with-podman-in-wasm > /hi.txt\nCMD [\"cat\",\"/hi.txt\"]\n" > /tmp/pdemo/Containerfile
podman build -t localhost/podman-wasm-demo /tmp/pdemo
podman run --rm localhost/podman-wasm-demo
'
```

</details>

<details>
<summary><strong>Python</strong> (<code>import unkernel_rs</code>)</summary>

```python
import unkernel_rs

PODMAN_SCRIPT = """
mkdir -p /run /tmp /var/tmp /var/lib/containers /sys/fs/cgroup /root
mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp
mount -t cgroup2 none /sys/fs/cgroup && mount /dev/wdb /var/lib/containers
export HOME=/root TMPDIR=/tmp CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf
printf '[storage]\ndriver = "overlay"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\n' \
  > /etc/containers/storage.conf

podman run --rm docker.io/library/hello-world
"""

with unkernel_rs.Vm(
    image="mgoltzsche/podman:minimal",
    memory_mib=384,
    cpus=2,
    net=True,
    data_disk="podman.img",
) as vm:
    print(vm.shell(PODMAN_SCRIPT, user="root", timeout_ms=120_000).stdout_text)
```

</details>

<details>
<summary><strong>Rust</strong> (<code>unkernel_rs::Vm</code>)</summary>

```rust
use std::path::PathBuf;
use std::time::Duration;
use unkernel_rs::{ExecOptions, NetConfig, Vm, VmConfig};

fn main() -> wasmtime::Result<()> {
    let vm = Vm::boot(VmConfig {
        image: Some("mgoltzsche/podman:minimal".into()),
        memory_mib: 384,
        cpus: 2,
        data_disk: Some(PathBuf::from("podman.img")),
        net: NetConfig {
            enabled: true,
            ..NetConfig::default()
        },
        ..VmConfig::default()
    })?;

    let mut opts = ExecOptions::shell(
        r#"
mkdir -p /run /tmp /var/tmp /var/lib/containers /sys/fs/cgroup /root
mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /var/tmp
mount -t cgroup2 none /sys/fs/cgroup && mount /dev/wdb /var/lib/containers
export HOME=/root TMPDIR=/tmp CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf
printf '[storage]\ndriver = "overlay"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\n' \
  > /etc/containers/storage.conf

podman run --rm docker.io/library/hello-world
"#,
    );
    opts.user = Some("root".into());
    opts.timeout = Some(Duration::from_secs(120));

    println!("{}", vm.exec(&opts)?.stdout_lossy());
    Ok(())
}
```

</details>

---

## 2. Init Systems & Auto-Starting Services

Built-in distros boot the unmodified upstream `pithings/unkernel` images, which intentionally use lightweight init systems so VMs boot in well under a second. When you attach a persistent `--disk`, you can add boot services — or even switch to full **OpenRC** or **`systemd`**.

**Which init system should I pick?**

| Setup | Distro | Boot time | Min RAM | `RamSnapshot` / `fork()` | Best for |
| --- | --- | --- | --- | --- | --- |
| BusyBox `/etc/inittab` *(default)* | Alpine | `< 1s` | `128 MiB` | Yes | Running 1–2 background daemons cleanly |
| **OpenRC** (`rc-service`, `rc-status`) | Alpine + `--disk` | `~1–2s` | `128 MiB` | Yes | Standard Alpine services (`dropbear`, `nginx`, etc.) |
| **`sysv-rc`** (`update-rc.d`) *(default)* | Debian + `--disk` | `< 1s` | `512 MiB` | Yes | Standard Debian packages that ship `/etc/init.d/*` scripts |
| **Debian `systemd`** (`systemctl`) | Debian + `--disk` | `~8–10s` | `512 MiB` | Limited | Full `systemctl` / unit files on stock Debian |
| Prebuilt `systemd` image | `--distro-file` | `~8–10s` | `512 MiB` | Limited | Zero-setup `systemd` (e.g. [`unkernel-nixos`](https://github.com/totto2727-org/unkernel-nixos)) |

<details>
<summary><strong>Alpine — Enable full OpenRC</strong> (<code>rc-service</code>, <code>rc-status</code>, <code>rc-update</code>)</summary>

**One-liner via `--stdin`:** [`scripts/guest/alpine-openrc.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/guest/alpine-openrc.sh) (or host wrapper [`scripts/setup-alpine-openrc.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/setup-alpine-openrc.sh))

```bash
unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root \
  -e EXTRA_PKGS=dropbear --stdin -- sh < scripts/guest/alpine-openrc.sh

# Or in a cloned repo:
./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear
```

Or run the steps manually — install `openrc`, tell it `unkernel` already configured networking (`rc_provide="loopback net"`), and add the OpenRC lines to `/etc/inittab` while keeping the `kw` / `kwbox` entries intact:

```bash
# Step 1: Set up OpenRC + dropbear once on a persistent disk
unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root -- sh -c '
apk add --no-cache openrc dropbear
cat << "EOF" >> /etc/rc.conf
rc_sys="lxc"
rc_provide="loopback net"
EOF
rc-update add dropbear default

cat << "EOF" > /etc/inittab
::sysinit:/usr/lib/kw/rc
::sysinit:/usr/lib/kw/welcome
::sysinit:/usr/lib/kw/net
::sysinit:/etc/kw-binfmt.sh
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default
hvc0::respawn:/usr/bin/kwbox tty login
::respawn:/usr/bin/kwbox tty serve
::ctrlaltdel:/sbin/reboot
::shutdown:/sbin/openrc shutdown
::shutdown:/usr/lib/kw/shutdown
EOF
sync
'

# Step 2: Reboot — OpenRC starts automatically and launches dropbear
unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root -- sh -c '
rc-status
rc-service dropbear status
'
```

*(For a simpler 1-line daemon without OpenRC, see [CLI Examples §6](examples-cli.md#6-auto-starting-services-on-boot-alpine-debian-sysv-rc-or-systemd).)*

</details>

<details>
<summary><strong>Debian — Enable real <code>systemd</code> as PID 1</strong> (<code>systemctl</code>)</summary>

**One-liner via `--stdin`:** [`scripts/guest/debian-systemd.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/guest/debian-systemd.sh) (or host wrapper [`scripts/setup-debian-systemd.sh`](https://github.com/NJannasch/unkernel-rs/blob/main/scripts/setup-debian-systemd.sh))

```bash
unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian-systemd.img \
  --timeout-ms 240000 -u root --stdin -- sh < scripts/guest/debian-systemd.sh

# Or in a cloned repo:
./scripts/setup-debian-systemd.sh ./debian-systemd.img
```

Or run the steps manually — upstream `debian.erofs` pins `systemd-sysv` to `-1` in `/etc/apt/preferences.d/kw-init` so `apt` stays on fast `sysv-rc`, **but `systemd` itself installs cleanly**. Wire up 3 small `kw-*` units and hand off PID 1 from `/usr/local/sbin/kw-init`:

```bash
# Step 1: Install systemd + wire up kw-* units on a persistent disk
unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian-systemd.img \
  --timeout-ms 240000 -u root -- sh -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y --no-install-recommends systemd

mkdir -p /etc/systemd/system/multi-user.target.wants /etc/systemd/journald.conf.d
printf "[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\nForwardToConsole=no\n" \
  > /etc/systemd/journald.conf.d/kw.conf

cat << "EOF" > /etc/systemd/system/kw-net.service
[Unit]
Description=unkernel Network Configuration
Before=network.target network-online.target
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/lib/kw/net
[Install]
WantedBy=multi-user.target
EOF

cat << "EOF" > /etc/systemd/system/kw-tty-serve.service
[Unit]
Description=unkernel Host TTY/Exec Server
After=kw-net.service
[Service]
Type=simple
ExecStart=/usr/bin/kwbox tty serve
Restart=always
RestartSec=1
[Install]
WantedBy=multi-user.target
EOF

cat << "EOF" > /etc/systemd/system/kw-tty-login.service
[Unit]
Description=unkernel Console Login on hvc0
After=systemd-user-sessions.service
ConditionPathExists=/dev/hvc0
[Service]
Type=simple
ExecStart=/usr/bin/kwbox tty login
Restart=always
RestartSec=1
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/hvc0
TTYReset=yes
TTYVHangup=yes
KillMode=process
[Install]
WantedBy=multi-user.target
EOF

ln -sf /etc/systemd/system/kw-net.service /etc/systemd/system/multi-user.target.wants/
ln -sf /etc/systemd/system/kw-tty-serve.service /etc/systemd/system/multi-user.target.wants/
ln -sf /etc/systemd/system/kw-tty-login.service /etc/systemd/system/multi-user.target.wants/
ln -sf /dev/null /etc/systemd/system/getty@tty1.service
ln -sf /dev/null /etc/systemd/system/console-getty.service
ln -sf /dev/null /etc/systemd/system/serial-getty@hvc0.service
ln -sf /dev/null /etc/systemd/system/systemd-modules-load.service
ln -sf /dev/null /etc/systemd/system/systemd-logind.service

cat << "EOF" > /usr/local/sbin/kw-init
#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[ "$$" = 1 ] || { echo "kw-init: must be PID 1" >&2; exit 1; }
[ -x /usr/lib/kw/rc ] && /usr/lib/kw/rc
if [ ! -s /etc/machine-id ]; then
  read -r uuid < /proc/sys/kernel/random/uuid
  printf "%s\n" "${uuid//-/}" > /etc/machine-id
fi
exec /usr/lib/systemd/systemd "$@"
EOF
chmod +x /usr/local/sbin/kw-init
sync
'

# Step 2: Reboot — systemd is now PID 1
unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian-systemd.img \
  --timeout-ms 45000 -u root -- sh -c '
ps -p 1 -o pid,comm,args
systemctl status kw-tty-serve --no-pager
'
```

*(For Debian's faster built-in `sysv-rc` via `update-rc.d` in CLI, Python, and Rust, see [CLI Examples §6](examples-cli.md#6-auto-starting-services-on-boot-alpine-debian-sysv-rc-or-systemd), [Python Examples §8](examples-python.md#8-auto-starting-services-on-boot-debian-sysv-rc-alpine-inittab-or-systemd), and [Rust Examples §4](examples-rust.md#4-auto-starting-services-on-boot-debian-sysv-rc-or-custom-systemd-image).)*

</details>

<details>
<summary><strong>Prebuilt <code>systemd</code> via <code>--distro-file</code></strong> (e.g. NixOS)</summary>

Pass any custom `systemd` EROFS image directly without modifying Alpine or Debian:

```bash
unkernel-rs shell --mem 512 --distro-file ./nixos.erofs
```

See [`totto2727-org/unkernel-nixos`](https://github.com/totto2727-org/unkernel-nixos) for prebuilt `aarch64-linux` NixOS images (`systemd` and `kw-init` variants).

</details>

---

## 3. GUI Apps & Desktops (Direct X11 / Termux-X11 vs. VNC)

The guest kernel is headless (`kwfb: no host display`), so graphical apps render over TCP to your host display server or a VNC viewer.

**Which display path should I pick?**

| Path | How it connects | Needs `--allow-lan`? | Best for |
| --- | --- | --- | --- |
| **Direct Host X11 / Termux-X11** | Guest `DISPLAY=10.0.2.2:0` → Host `127.0.0.1:6000` | Yes | **Android (`termux-x11`)**, Linux Xorg, macOS XQuartz — no `Xvfb` or `mesa` needed in guest |
| **Headless VNC** | Host `-p 127.0.0.1:5900:5900` → Guest `x11vnc` | **No** | Isolated full desktop session (`Xvfb` + `fluxbox` + `x11vnc`) |

<details>
<summary><strong>Direct Termux-X11 / Host X11</strong> — CLI, Python, Rust, Kotlin &amp; Swift</summary>

With `--net --allow-lan`, SLiRP gateway `10.0.2.2` automatically aliases host `127.0.0.1` (blocked by default when `--allow-lan` is omitted).

**CLI / Termux:**
```bash
# Terminal 1 (on host, e.g. Termux):
termux-x11 :0 -listen tcp &
DISPLAY=:0 xhost +127.0.0.1

# Terminal 2 (launch VM and point DISPLAY at 10.0.2.2:0):
unkernel-rs shell --mem 512 --net --allow-lan --disk ./gui.img
# Inside guest:
export DISPLAY=10.0.2.2:0
# Run any installed X11 app (e.g. xterm, fluxbox, xclock)
```

**Python:**
```python
import unkernel_rs

with unkernel_rs.Vm(memory_mib=512, net=True, allow_lan=True, data_disk="gui.img") as vm:
    vm.shell("DISPLAY=10.0.2.2:0 xclock", timeout_ms=60_000)
```

**Rust:**
```rust
use unkernel_rs::{ExecOptions, NetConfig, Vm, VmConfig};

let vm = Vm::boot(VmConfig {
    memory_mib: 512,
    net: NetConfig { enabled: true, allow_lan: true, ..NetConfig::default() },
    ..VmConfig::default()
})?;
let mut opts = ExecOptions::shell("xclock");
opts.env.insert("DISPLAY".into(), "10.0.2.2:0".into());
vm.exec(&opts)?;
```

**Kotlin / Swift (UniFFI):** set `net = true` and `allowLan = true` in `defaultVmOptions()`, then run `DISPLAY=10.0.2.2:0 <app>` inside `vm.shell(...)`.

</details>

<details>
<summary><strong>Headless VNC Desktop</strong> (no <code>--allow-lan</code> required)</summary>

Forward `-p 127.0.0.1:5900:5900` into a guest running `Xvfb` + `fluxbox` + `x11vnc`, then connect any VNC viewer to `vnc://127.0.0.1:5900`.

- Ready-to-run script: [`bindings/python/examples/desktop_vnc.py`](https://github.com/NJannasch/unkernel-rs/blob/main/bindings/python/examples/desktop_vnc.py)
- **First-run note:** On Alpine `v3.24`, `xvfb` pulls `mesa-egl` (~260 MiB across 86 packages), so first-time package installation onto a fresh `--disk` takes a few minutes over guest SLiRP (`cpus=2` and a generous timeout are recommended). Subsequent boots reuse the persistent disk in ~3–5 seconds.

</details>

---

## 4. Growing a Persistent `--disk` Past 4 GiB

`--disk <path>` auto-creates a **sparse 4 GiB** `ext4` image (only written blocks use real disk space on Linux/Termux `ext4`/`f2fs` and macOS APFS). When you need more space — e.g. for toolchains or container layers — resize the host file while the VM is stopped. On the next boot, the guest initramfs runs `kwbox growfs` automatically.

> **Two caveats to know:**
> 1. `/data` itself is owned by `root:root` (use `-u root` to write directly to `/data/...`, while the rootfs overlay transparently uses the grown space for normal users).
> 2. If you export portable `.uksnap` disk snapshots, virtual disk sizes up to **64 GiB** are supported, but the non-zero base payload is capped at **4 GiB**. For unbounded host-sized workspace storage, prefer `-m ./host-dir:/work:rw`.

<details>
<summary><strong>CLI &amp; Termux</strong> — <code>truncate -s</code></summary>

```bash
# 1. Create initial 4 GiB sparse disk (if missing)
unkernel-rs exec --disk ./work.img -- df -h /data

# 2. Grow to 8 GiB while VM is stopped, then boot — kwbox growfs expands /data automatically
truncate -s 8G ./work.img
unkernel-rs exec --disk ./work.img -- df -h /data   # -> ~7.8G available
```

</details>

<details>
<summary><strong>Python</strong> — <code>os.truncate</code></summary>

```python
import os
import unkernel_rs

# Grow an existing disk image to 8 GiB before booting
if os.path.exists("work.img") and os.path.getsize("work.img") < 8 * 1024**3:
    os.truncate("work.img", 8 * 1024**3)

with unkernel_rs.Vm(data_disk="work.img") as vm:
    print(vm.shell("df -h /data").stdout_text)
```

</details>

<details>
<summary><strong>Rust</strong> — <code>File::set_len</code></summary>

```rust
use std::fs::OpenOptions;
use std::path::PathBuf;
use unkernel_rs::{ExecOptions, Vm, VmConfig};

let disk = PathBuf::from("work.img");
if disk.exists() && disk.metadata()?.len() < (8 << 30) {
    OpenOptions::new().write(true).open(&disk)?.set_len(8 << 30)?;
}

let vm = Vm::boot(VmConfig { data_disk: Some(disk), ..VmConfig::default() })?;
println!("{}", vm.exec(&ExecOptions::shell("df -h /data"))?.stdout_lossy());
```

</details>
