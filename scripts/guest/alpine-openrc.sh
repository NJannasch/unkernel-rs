#!/bin/sh
# Guest script: enable full OpenRC on a persistent Alpine --disk image.
#
# Run via stdin from any host OS (Linux, macOS, Termux, Windows PowerShell):
#   unkernel-rs exec --distro alpine --net --disk ./alpine-openrc.img -u root \
#     --stdin -- sh -s dropbear < scripts/guest/alpine-openrc.sh
#
# Or directly inside an interactive `unkernel-rs shell` as root.
set -eu

EXTRA_PKGS="${EXTRA_PKGS:-$*}"
apk add --no-cache openrc ${EXTRA_PKGS:-}

grep -q '^rc_sys=' /etc/rc.conf 2>/dev/null || echo 'rc_sys="lxc"' >> /etc/rc.conf
grep -q '^rc_provide=' /etc/rc.conf 2>/dev/null || echo 'rc_provide="loopback net"' >> /etc/rc.conf

for pkg in ${EXTRA_PKGS:-}; do
  if [ -x "/etc/init.d/$pkg" ]; then
    rc-update add "$pkg" default
  fi
done

cat << 'EOF' > /etc/inittab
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
