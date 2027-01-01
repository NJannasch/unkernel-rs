#!/usr/bin/env bash
# Host wrapper: configure a persistent Alpine --disk image to boot with OpenRC
# by piping scripts/guest/alpine-openrc.sh via `unkernel-rs exec --stdin`.
#
# Usage:
#   ./scripts/setup-alpine-openrc.sh <disk.img> [extra_apk_packages...]
#
# Example:
#   ./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear
#
# Environment overrides:
#   UNKERNEL_BIN   Path to unkernel-rs binary (default: unkernel-rs)
#   UNKERNEL_MEM   Guest RAM in MiB (default: 256)
#   UNKERNEL_CPUS  Guest vCPUs (default: 1)

set -euo pipefail

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUEST_SCRIPT="$SCRIPT_DIR/guest/alpine-openrc.sh"
if [[ ! -r "$GUEST_SCRIPT" ]]; then
  echo "error: missing $GUEST_SCRIPT (clone the repo, or pipe scripts/guest/alpine-openrc.sh directly via --stdin)" >&2
  exit 1
fi

DISK="$1"
shift
EXTRA_PKGS=("$@")

UNKERNEL_BIN="${UNKERNEL_BIN:-unkernel-rs}"
UNKERNEL_MEM="${UNKERNEL_MEM:-256}"
UNKERNEL_CPUS="${UNKERNEL_CPUS:-1}"

for pkg in "${EXTRA_PKGS[@]}"; do
  if [[ ! "$pkg" =~ ^[a-zA-Z0-9._+-]+$ ]]; then
    echo "error: invalid apk package name: $pkg" >&2
    exit 1
  fi
done

echo "Configuring Alpine OpenRC on persistent disk: $DISK"
"$UNKERNEL_BIN" exec \
  --distro alpine \
  --mem "$UNKERNEL_MEM" \
  --cpus "$UNKERNEL_CPUS" \
  --net \
  --disk "$DISK" \
  --timeout-ms 120000 \
  -u root \
  -e "EXTRA_PKGS=${EXTRA_PKGS[*]:-}" \
  --stdin -- sh < "$GUEST_SCRIPT"

echo "Done! Next boot will start OpenRC automatically:"
echo "  $UNKERNEL_BIN exec --distro alpine --net --disk \"$DISK\" -u root -- rc-status"
