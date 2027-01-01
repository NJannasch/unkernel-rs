#!/bin/sh
# Guest script: switch a persistent Debian --disk image to real systemd (PID 1).
#
# Run via stdin from any host OS (Linux, macOS, Termux, Windows PowerShell):
#   unkernel-rs exec --distro debian --mem 512 --cpus 2 --net --disk ./debian-systemd.img \
#     --timeout-ms 240000 -u root --stdin -- sh -s < scripts/guest/debian-systemd.sh
#
# Optional extra apt packages: pass via `sh -s pkg1 pkg2` or `-e EXTRA_PKGS="pkg1 pkg2"`.
set -eu

EXTRA_PKGS="${EXTRA_PKGS:-$*}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends systemd ${EXTRA_PKGS:-}

mkdir -p /etc/systemd/system/multi-user.target.wants /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\nForwardToConsole=no\n' \
  > /etc/systemd/journald.conf.d/kw.conf

cat << 'EOF' > /etc/systemd/system/kw-net.service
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

cat << 'EOF' > /etc/systemd/system/kw-tty-serve.service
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

cat << 'EOF' > /etc/systemd/system/kw-tty-login.service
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

cat << 'EOF' > /usr/local/sbin/kw-init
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
