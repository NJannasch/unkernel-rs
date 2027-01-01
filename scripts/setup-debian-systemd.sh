#!/usr/bin/env bash
# Host wrapper: switch a persistent Debian --disk image to real systemd (PID 1)
# by piping scripts/guest/debian-systemd.sh via `unkernel-rs exec --stdin`.
#
# Usage:
#   ./scripts/setup-debian-systemd.sh <disk.img> [extra_apt_packages...]
#
# Example:
#   ./scripts/setup-debian-systemd.sh ./debian-systemd.img
#
# Environment overrides:
#   UNKERNEL_BIN   Path to unkernel-rs binary (default: unkernel-rs)
#   UNKERNEL_MEM   Guest RAM in MiB (default: 512)
#   UNKERNEL_CPUS  Guest vCPUs (default: 2)

set -euo pipefail

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUEST_SCRIPT="$SCRIPT_DIR/guest/debian-systemd.sh"
if [[ ! -r "$GUEST_SCRIPT" ]]; then
  echo "error: missing $GUEST_SCRIPT (clone the repo, or pipe scripts/guest/debian-systemd.sh directly via --stdin)" >&2
  exit 1
fi

DISK="$1"
shift
EXTRA_PKGS=("$@")

UNKERNEL_BIN="${UNKERNEL_BIN:-unkernel-rs}"
UNKERNEL_MEM="${UNKERNEL_MEM:-512}"
UNKERNEL_CPUS="${UNKERNEL_CPUS:-2}"

for pkg in "${EXTRA_PKGS[@]}"; do
  if [[ ! "$pkg" =~ ^[a-zA-Z0-9._+-]+$ ]]; then
    echo "error: invalid apt package name: $pkg" >&2
    exit 1
  fi
done

echo "Configuring Debian systemd (PID 1) on persistent disk: $DISK"
"$UNKERNEL_BIN" exec \
  --distro debian \
  --mem "$UNKERNEL_MEM" \
  --cpus "$UNKERNEL_CPUS" \
  --net \
  --disk "$DISK" \
  --timeout-ms 240000 \
  -u root \
  -e "EXTRA_PKGS=${EXTRA_PKGS[*]:-}" \
  --stdin -- sh < "$GUEST_SCRIPT"

echo "Done! Next boot will launch systemd as PID 1 (allow ~10s on boot):"
echo "  $UNKERNEL_BIN exec --distro debian --mem $UNKERNEL_MEM --cpus $UNKERNEL_CPUS --net --disk \"$DISK\" --timeout-ms 45000 -u root -- systemctl status kw-tty-serve --no-pager"
