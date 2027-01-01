#!/usr/bin/env bash
# Configure a persistent Alpine --disk image to boot with OpenRC on unkernel-rs.
#
# Usage:
#   ./scripts/setup-alpine-openrc.sh <disk.img> [extra_apk_packages...]
#
# Example:
#   ./scripts/setup-alpine-openrc.sh ./alpine-openrc.img dropbear
#   unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -- rc-status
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

DISK="$1"
shift
EXTRA_PKGS=("$@")

UNKERNEL_BIN="${UNKERNEL_BIN:-unkernel-rs}"
UNKERNEL_MEM="${UNKERNEL_MEM:-256}"
UNKERNEL_CPUS="${UNKERNEL_CPUS:-1}"

# Validate extra package names strictly before interpolating into guest shell.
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
  -- sh -c '
set -eu
apk add --no-cache openrc ${EXTRA_PKGS:-}

grep -q "^rc_sys=" /etc/rc.conf 2>/dev/null || echo "rc_sys=\"lxc\"" >> /etc/rc.conf
grep -q "^rc_provide=" /etc/rc.conf 2>/dev/null || echo "rc_provide=\"loopback net\"" >> /etc/rc.conf

for pkg in ${EXTRA_PKGS:-}; do
  if [ -x "/etc/init.d/$pkg" ]; then
    rc-update add "$pkg" default
  fi
done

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

echo "Done! Next boot will start OpenRC automatically:"
echo "  $UNKERNEL_BIN exec --distro alpine --net --disk \"$DISK\" -u root -- rc-status"
