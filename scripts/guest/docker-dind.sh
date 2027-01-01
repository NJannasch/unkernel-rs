#!/bin/sh
# Guest script: start real dockerd (overlay2 + cgroup2 + runc + compose v2)
# inside `--image docker:27-dind` and run $USER_CMD.
#
# Run via stdin from any host OS (Linux, macOS, Termux, Windows PowerShell):
#   unkernel-rs exec --image docker:27-dind --mem 768 --cpus 2 --net --disk ./docker.img \
#     --timeout-ms 180000 -u root --stdin -- sh -s "docker run --rm hello-world" < scripts/guest/docker-dind.sh
#
# Uses persistent ext4 /dev/wdb when --disk is attached, otherwise falls back to tmpfs.
set -eu

USER_CMD="${USER_CMD:-$*}"

mkdir -p /run /tmp /var/lib/docker /sys/fs/cgroup
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t cgroup2 none /sys/fs/cgroup
if [ -b /dev/wdb ]; then
  mount /dev/wdb /var/lib/docker
else
  mount -t tmpfs tmpfs /var/lib/docker
fi

dockerd --host=unix:///run/docker.sock >/tmp/dockerd.log 2>&1 &
DPID=$!
trap 'kill "$DPID" 2>/dev/null || true; wait "$DPID" 2>/dev/null || true' EXIT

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
if [ -n "${USER_CMD:-}" ]; then
  sh -c "$USER_CMD"
else
  docker version
  docker info --format 'Server={{.ServerVersion}} Driver={{.Driver}} Cgroup=v{{.CgroupVersion}}'
fi
