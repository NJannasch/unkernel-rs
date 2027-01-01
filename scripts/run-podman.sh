#!/usr/bin/env bash
# Host wrapper: run daemonless Podman (crun + native kernel overlay) inside
# unkernel-rs by piping scripts/guest/podman.sh via `unkernel-rs exec --stdin`.
#
# Usage:
#   ./scripts/run-podman.sh <disk.img> [-- <shell_command>]
#
# Examples:
#   ./scripts/run-podman.sh ./podman.img -- podman run --rm docker.io/library/hello-world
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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUEST_SCRIPT="$SCRIPT_DIR/guest/podman.sh"
if [[ ! -r "$GUEST_SCRIPT" ]]; then
  echo "error: missing $GUEST_SCRIPT (clone the repo, or pipe scripts/guest/podman.sh directly via --stdin)" >&2
  exit 1
fi

DISK="$1"
shift
if [[ "${1:-}" == "--" ]]; then
  shift
fi

if [[ $# -eq 0 ]]; then
  USER_CMD=""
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
  --stdin -- sh < "$GUEST_SCRIPT"
