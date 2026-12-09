"""CLI entry point (`unkernel-mcp` / `python -m unkernel_rs.mcp`) for the stdio MCP server."""

import argparse
from typing import Optional, Sequence

from unkernel_rs._native import run_mcp_stdio


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        prog="unkernel-mcp",
        description="Model Context Protocol (MCP) stdio server backed by a sandboxed Linux 7.x Wasm micro-VM",
    )
    parser.add_argument("--mem", type=int, default=128, help="Guest RAM in MiB (default: 128)")
    parser.add_argument("--cpus", type=int, default=1, help="Guest virtual CPUs (1 to 16)")
    parser.add_argument("--distro", default="alpine", help='Distro image ("alpine", "debian", or "none")')
    parser.add_argument("--bundle", default=None, help="Custom unkernel.wasm bundle path")
    parser.add_argument(
        "--no-disk-cache",
        action="store_true",
        help="Compile from Wasm without using cached native code",
    )
    parser.add_argument(
        "--mount",
        action="append",
        default=[],
        help="Host directory mount HOST:GUEST[:ro|rw|cow] (repeatable)",
    )
    parser.add_argument("--disk", default=None, help="Persistent ext4 overlay disk path")
    parser.add_argument("--snapshot-dir", help="Directory for portable MCP snapshot files")
    parser.add_argument("--disk-snapshot", action="store_true", help="Keep ext4 writes in-memory (CoW)")
    parser.add_argument("--net", action="store_true", help="Enable outbound user-space NAT networking")
    parser.add_argument("--allow-lan", action="store_true", help="Allow outbound LAN/loopback IPv4")
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Restrict outbound DNS & TCP to allowed domain(s) (repeatable; implies --net)",
    )
    parser.add_argument(
        "-p",
        "--publish",
        action="append",
        default=[],
        help="Forward host TCP port into guest ([HOST_IP:]HOST_PORT:GUEST_PORT; keeps outbound egress blocked unless --net is set)",
    )
    parser.add_argument(
        "--vmi-tls",
        action="store_true",
        help="Enable Level-3 SharedMemory zero-MITM TLS decryption & auditing",
    )
    parser.add_argument("--sandbox", action="store_true", help="Apply Linux Landlock self-sandbox")
    args = parser.parse_args(argv)

    run_mcp_stdio(
        memory_mib=args.mem,
        cpus=args.cpus,
        distro=args.distro,
        bundle_file=args.bundle,
        no_disk_cache=args.no_disk_cache,
        mounts=args.mount or None,
        data_disk=args.disk,
        data_disk_snapshot=args.disk_snapshot,
        net=args.net,
        allow_lan=args.allow_lan,
        allow_hosts=args.allow_host or None,
        port_forwards=args.publish or None,
        vmi_tls=args.vmi_tls,
        sandbox=args.sandbox,
        snapshot_dir=args.snapshot_dir,
    )


if __name__ == "__main__":
    main()
