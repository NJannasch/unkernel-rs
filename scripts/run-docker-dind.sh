#!/usr/bin/env bash
# Boot real Docker Engine (dockerd + containerd + runc + overlay2 + compose v2)
# inside an unkernel-rs micro-VM using the official docker:27-dind OCI image.
#
# Usage:
#   ./scripts/run-docker-dind.sh <disk.img> [-- <shell_command>]
#
# Examples:
#   ./scripts/run-docker-dind.sh ./docker.img -- 'docker run --rm hello-world'
#   ./scripts/run-docker-dind.sh ./docker.img -- 'docker info'
#
# Environment overrides:
#   UNKERNEL_BIN         Path to unkernel-rs binary (default: unkernel-rs)
#   UNKERNEL_MEM         Guest RAM in MiB (default: 768)
#   UNKERNEL_CPUS        Guest vCPUs (default: 2)
#   UNKERNEL_TIMEOUT_MS  Guest command timeout in ms (default: 180000)
#   DOCKER_DIND_IMAGE    OCI image ref (default: docker:27-dind)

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
  USER_CMD="docker version && docker info --format 'Server={{.ServerVersion}} Driver={{.Driver}} Cgroup=v{{.CgroupVersion}}'"
elif [[ $# -eq 1 ]]; then
  USER_CMD="$1"
else
  printf -v USER_CMD '%q ' "$@"
fi

UNKERNEL_BIN="${UNKERNEL_BIN:-unkernel-rs}"
UNKERNEL_MEM="${UNKERNEL_MEM:-768}"
UNKERNEL_CPUS="${UNKERNEL_CPUS:-2}"
UNKERNEL_TIMEOUT_MS="${UNKERNEL_TIMEOUT_MS:-180000}"
DOCKER_DIND_IMAGE="${DOCKER_DIND_IMAGE:-docker:27-dind}"

"$UNKERNEL_BIN" exec \
  --image "$DOCKER_DIND_IMAGE" \
  --mem "$UNKERNEL_MEM" \
  --cpus "$UNKERNEL_CPUS" \
  --net \
  --disk "$DISK" \
  --timeout-ms "$UNKERNEL_TIMEOUT_MS" \
  -u root \
  -e "USER_CMD=$USER_CMD" \
  -- sh -c '
set -eu
mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup
mount /dev/wdb /var/lib/docker

dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
trap "kill $DPID 2>/dev/null || true; wait $DPID 2>/dev/null || true" EXIT

ready=0
for i in $(seq 1 25); do
  if docker -H unix:///run/docker.sock info >/dev/null 2>&1; then
    ready=1
    break
  fi
  kill -0 "$DPID" 2>/dev/null || break
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "error: dockerd failed to start" >&2
  tail -n 30 /tmp/dockerd.log >&2 || true
  exit 1
fi

export DOCKER_HOST=unix:///run/docker.sock
sh -c "$USER_CMD"
'
