#!/bin/sh
# Guest script: configure daemonless Podman (crun + native kernel overlay + cgroup v2)
# inside `--image mgoltzsche/podman:minimal` and run $USER_CMD.
#
# Run via stdin from any host OS (Linux, macOS, Termux, Windows PowerShell):
#   unkernel-rs exec --image mgoltzsche/podman:minimal --mem 384 --cpus 2 --net --disk ./podman.img \
#     --timeout-ms 120000 -u root --stdin -- sh -s "podman run --rm docker.io/library/hello-world" < scripts/guest/podman.sh
#
# Uses persistent ext4 /dev/wdb when --disk is attached, otherwise falls back to tmpfs.
set -eu

USER_CMD="${USER_CMD:-$*}"

mkdir -p /run /tmp /var/tmp /var/lib/containers /sys/fs/cgroup /root
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var/tmp
mount -t cgroup2 none /sys/fs/cgroup
if [ -b /dev/wdb ]; then
  mount /dev/wdb /var/lib/containers
else
  mount -t tmpfs tmpfs /var/lib/containers
fi

export HOME=/root TMPDIR=/tmp CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf
cat << 'EOF' > /etc/containers/storage.conf
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
EOF

if [ -n "${USER_CMD:-}" ]; then
  sh -c "$USER_CMD"
else
  podman info --format 'ver={{.Version.Version}} runtime={{.Host.OCIRuntime.Name}} storage={{.Store.GraphDriverName}} cgroup={{.Host.CgroupsVersion}}'
fi
