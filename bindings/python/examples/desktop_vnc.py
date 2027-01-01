"""Boot a Linux 7.x Wasm desktop (Xvfb + Fluxbox + xterm + x11vnc) from Python.

Usage:
    pip install unkernel-rs
    python bindings/python/examples/desktop_vnc.py

Then connect any VNC viewer (macOS Screen Sharing, Remmina, TigerVNC) to:
    vnc://127.0.0.1:5900

First run installs packages onto the 4 GiB sparse `desktop.ext4` overlay (note:
Alpine 3.24's `xvfb` pulls `mesa-egl` ~260 MiB, so first install can take a few
minutes over guest SLiRP); subsequent runs boot straight into the desktop in ~3–5s.
For a lighter GUI without `Xvfb`, connect directly to a host X11 / Termux-X11 TCP
server with `allow_lan=True` and `DISPLAY=10.0.2.2:0` (see `docs/recipes.md`).
Zero Docker, zero KVM, zero root!
"""

import unkernel_rs

VNC_PORT = 5900

print("Booting Linux 7.x Wasm desktop VM...")
with unkernel_rs.Vm(
    memory_mib=512,
    cpus=2,
    data_disk="desktop.ext4",
    net=True,
    port_forwards=[f"127.0.0.1:{VNC_PORT}:5900"],
) as vm:
    setup = vm.shell(
        "if ! which Xvfb >/dev/null 2>&1; then "
        "  grep -q community /etc/apk/repositories || "
        "    echo https://dl-cdn.alpinelinux.org/alpine/v3.24/community >> /etc/apk/repositories; "
        "  apk update && apk add --no-cache xvfb x11vnc fluxbox xterm font-dejavu; "
        "fi && "
        "mkdir -p /tmp/.X11-unix && chmod 1777 /tmp/.X11-unix && "
        "setsid Xvfb :0 -screen 0 1024x768x24 -ac </dev/null >/tmp/xvfb.log 2>&1 & "
        "for i in $(seq 1 30); do [ -S /tmp/.X11-unix/X0 ] && break; sleep 0.5; done && "
        "setsid env DISPLAY=:0 fluxbox </dev/null >/tmp/fluxbox.log 2>&1 & "
        "sleep 1 && "
        "setsid env DISPLAY=:0 xterm </dev/null >/tmp/xterm.log 2>&1 & "
        "setsid x11vnc -display :0 -nopw -forever -shared -listen 0.0.0.0 -rfbport 5900 -noxdamage "
        "</dev/null >/tmp/x11vnc.log 2>&1 & "
        "for i in $(seq 1 30); do netstat -tln 2>/dev/null | grep -q ':5900 ' && break; sleep 0.5; done",
        user="root",
        timeout_ms=420_000,
    )
    if not setup.ok:
        raise RuntimeError(f"Guest desktop setup failed:\n{setup.stderr_text}")

    print(f"\nLinux 7.3 desktop ready! Connect your VNC viewer to:\n")
    print(f"  vnc://127.0.0.1:{VNC_PORT}\n")
    input("Press Enter to shut down the VM...")
