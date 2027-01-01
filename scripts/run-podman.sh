#!/usr/bin/env bash
# Run daemonless Podman (crun + native kernel overlay + cgroup v2) inside an
# unkernel-rs micro-VM in as little as 384 MiB RAM.
#
# Usage:
#   ./scripts/run-podman.sh <disk.img> [-- <shell_command>]
#
# Examples:
#   ./scripts/run-podman.sh ./podman.img -- 'podman run --rm docker.io/library/hello-world'
#   ./scripts/run-podman.sh ./podman.img -- 'podman info'
#
# Environment overrides:
#   UNKERNEL_BIN         Path to unkernel-rs binary (default: unkernel-rs)
#   UNKERNEL_MEM         Guest RAM in MiB (default: 384)
#   UNKERNEL_CPUS        Guest vCPUs (default: 2)
#   UNKERNEL_TIMEOUT_MS  Guest command timeout in ms (default: 120000)
#   PODMAN_IMAGE         OCI image ref (default: mgoltzsche/podman:minimal)

set -euo pipefail

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

DISK="$1"
shift
if [[ "${1:-}" == "--" ]]; then
  shift
fi

if [[ $# -eq 0 ]]; then
  USER_CMD="podman info --format 'ver={{.Version.Version}} runtime={{.Host.OCIRuntime.Name}} storage={{.Store.GraphDriverName}} cgroup={{.Host.CgroupsVersion}}'"
elif [[ $# -eq 1 ]]; then
  USER_CMD="$1"
else
  printf -v USER_CMD '%q ' "$@"
fi

UNKERNEL_BIN="${UNKERNEL_BIN:-unkernel-rs}"
UNKERNEL_MEM="${UNKERNEL_MEM:-384}"
UNKERNEL_CPUS="${UNKERNEL_CPUS:-2}"
UNKERNEL_TIMEOUT_MS="${UNKERNEL_TIMEOUT_MS:-120000}"
PODMAN_IMAGE="${PODMAN_IMAGE:-mgoltzsche/podman:minimal}"

"$UNKERNEL_BIN" exec \
  --image "$PODMAN_IMAGE" \
  --mem "$UNKERNEL_MEM" \
  --cpus "$UNKERNEL_CPUS" \
  --net \
  --disk "$DISK" \
  --timeout-ms "$UNKERNEL_TIMEOUT_MS" \
  -u root \
  -e "USER_CMD=$USER_CMD" \
  -- sh -c '
set -eu
mkdir -p /run /tmp /var/tmp /var/lib/containers /sys/fs/cgroup /root
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var/tmp
mount -t cgroup2 none /sys/fs/cgroup
mount /dev/wdb /var/lib/containers

export HOME=/root TMPDIR=/tmp CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf
cat > /etc/containers/storage.conf <<EOF
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
EOF

sh -c "$USER_CMD"
'
