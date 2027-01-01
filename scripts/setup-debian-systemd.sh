#!/usr/bin/env bash
# Configure a persistent Debian --disk image to boot with real systemd as PID 1 on unkernel-rs.
#
# Usage:
#   ./scripts/setup-debian-systemd.sh <disk.img> [extra_apt_packages...]
#
# Example:
#   ./scripts/setup-debian-systemd.sh ./debian-systemd.img
#   unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian-systemd.img \
#     --timeout-ms 45000 -u root -- systemctl status kw-tty-serve --no-pager
#
# Environment overrides:
#   UNKERNEL_BIN   Path to unkernel-rs binary (default: unkernel-rs)
#   UNKERNEL_MEM   Guest RAM in MiB (default: 512)
#   UNKERNEL_CPUS  Guest vCPUs (default: 2)

set -euo pipefail

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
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
  -- sh -c '
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends systemd ${EXTRA_PKGS:-}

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

echo "Done! Next boot will launch systemd as PID 1 (allow ~10s on boot):"
echo "  $UNKERNEL_BIN exec --distro debian --mem $UNKERNEL_MEM --cpus $UNKERNEL_CPUS --net --disk \"$DISK\" --timeout-ms 45000 -u root -- systemctl status kw-tty-serve --no-pager"
