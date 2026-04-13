#!/usr/bin/env python3
"""
Unified firewall tool.

Merges:
- firewall_listener.py (listener detection + iptables protect/flush/status)
- firewall_port_control.py (UFW controls)

Adds:
- monitor mode for continuous listener monitoring while running.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any

import firewall_listener as listener
import firewall_port_control as ufw


def _unique_ports(listeners: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate listeners by (proto, port) for firewall rules."""
    seen: set[tuple[str, int]] = set()
    unique: list[dict[str, Any]] = []
    for item in listeners:
        proto = str(item.get("proto", "")).lower()
        try:
            port = int(item.get("port"))
        except Exception:
            continue
        key = (proto, port)
        if key in seen:
            continue
        seen.add(key)
        unique.append({"proto": proto, "port": port})
    return unique


def _listener_signature(listeners: list[dict[str, Any]]) -> tuple[tuple[str, str, int], ...]:
    """Stable signature used to detect changes in monitor mode."""
    rows: list[tuple[str, str, int]] = []
    for item in listeners:
        proto = str(item.get("proto", "")).lower()
        addr = str(item.get("addr", ""))
        try:
            port = int(item.get("port"))
        except Exception:
            continue
        rows.append((proto, addr, port))
    return tuple(sorted(rows))


def cmd_detect() -> int:
    listener.require_linux()
    current = listener.detect_listeners()
    listener.print_listeners(current)
    return 0


def cmd_status() -> int:
    listener.require_linux()
    listener.require_root()
    listener.iptables_status()
    return 0


def cmd_flush() -> int:
    listener.require_linux()
    listener.require_root()
    listener.flush_rules()
    return 0


def cmd_protect(my_ip: str) -> int:
    listener.require_linux()
    listener.require_root()
    current = listener.detect_listeners()
    listener.print_listeners(current)
    ports = _unique_ports(current)
    listener.apply_rules(my_ip, ports if ports else None)
    return 0


def cmd_allow_my_ip(my_ip: str) -> int:
    """
    INPUT: allow only --my-ip, drop all others.
    OUTPUT: allow all.
    """
    listener.require_linux()
    listener.require_root()
    listener.apply_rules(my_ip, None)
    return 0


def cmd_monitor(my_ip: str | None, interval: int, auto_protect: bool, verbose: bool) -> int:
    listener.require_linux()
    if auto_protect:
        listener.require_root()
        if not my_ip:
            print("Error: --my-ip is required when --auto-protect is enabled.", file=sys.stderr)
            return 2

    print(
        "Monitor mode started. Press Ctrl+C to stop.\n"
        f"  interval={interval}s auto_protect={auto_protect}"
        + (f" my_ip={my_ip}" if my_ip else "")
    )

    previous_sig: tuple[tuple[str, str, int], ...] | None = None
    try:
        while True:
            current = listener.detect_listeners()
            current_sig = _listener_signature(current)
            ts = time.strftime("%Y-%m-%d %H:%M:%S")

            if previous_sig != current_sig:
                print(f"\n[{ts}] Listener set changed. Total listeners: {len(current)}")
                listener.print_listeners(current)
                if auto_protect:
                    ports = _unique_ports(current)
                    listener.apply_rules(my_ip, ports if ports else None)
            elif verbose:
                print(f"[{ts}] No change ({len(current)} listeners)")

            previous_sig = current_sig
            time.sleep(max(1, interval))
    except KeyboardInterrupt:
        print("\nStopped monitor mode.")
        return 0


def cmd_ufw(args: argparse.Namespace) -> int:
    ufw.ensure_linux()
    if not args.sudo and os.geteuid() != 0:
        print(
            "Warning: Not running as root. Use --sudo or run as root if commands fail.",
            file=sys.stderr,
        )

    command = args.ufw_command
    if command == "status":
        return ufw.run_ufw(["status", "verbose"], args.sudo)
    if command == "enable":
        return ufw.run_ufw(["--force", "enable"], args.sudo)
    if command == "disable":
        return ufw.run_ufw(["disable"], args.sudo)
    if command == "list-apps":
        return ufw.run_ufw(["app", "list"], args.sudo)
    if command == "allow":
        return ufw.run_ufw(ufw.build_rule(["allow"], args.port, args.protocol, args.from_ip), args.sudo)
    if command == "deny":
        return ufw.run_ufw(ufw.build_rule(["deny"], args.port, args.protocol, args.from_ip), args.sudo)
    if command == "delete-allow":
        return ufw.run_ufw(
            ufw.build_rule(["delete", "allow"], args.port, args.protocol, args.from_ip),
            args.sudo,
        )
    if command == "delete-deny":
        return ufw.run_ufw(
            ufw.build_rule(["delete", "deny"], args.port, args.protocol, args.from_ip),
            args.sudo,
        )
    if command == "allow-app":
        return ufw.run_ufw(["allow", args.app], args.sudo)
    if command == "deny-app":
        return ufw.run_ufw(["deny", args.app], args.sudo)

    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified firewall tool (iptables listener protection + UFW + monitor mode)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("detect", help="Detect and list listening ports/services")
    sub.add_parser("status", help="Show iptables status")
    sub.add_parser("flush", help="Flush rules created by listener firewall tool")

    protect_p = sub.add_parser("protect", help="Detect listeners and apply iptables protection")
    protect_p.add_argument("--my-ip", required=True, help="Your trusted source IP")

    allow_my_ip_p = sub.add_parser(
        "allow-my-ip",
        help="INPUT only from your IP, OUTPUT allow all",
    )
    allow_my_ip_p.add_argument("--my-ip", required=True, help="Your trusted source IP")

    monitor_p = sub.add_parser("monitor", help="Continuously monitor listeners while running")
    monitor_p.add_argument("--interval", type=int, default=5, help="Seconds between checks (default: 5)")
    monitor_p.add_argument(
        "--auto-protect",
        action="store_true",
        help="Re-apply iptables protection whenever listener set changes",
    )
    monitor_p.add_argument("--my-ip", help="Trusted source IP (required with --auto-protect)")
    monitor_p.add_argument("--verbose", action="store_true", help="Print heartbeat when no changes detected")

    ufw_p = sub.add_parser("ufw", help="UFW firewall controls")
    ufw_p.add_argument("--sudo", action="store_true", help="Prefix UFW commands with sudo")
    ufw_sub = ufw_p.add_subparsers(dest="ufw_command", required=True)

    ufw_sub.add_parser("status", help="Show firewall status")
    ufw_sub.add_parser("enable", help="Enable UFW")
    ufw_sub.add_parser("disable", help="Disable UFW")
    ufw_sub.add_parser("list-apps", help="List available app profiles")

    rule_parser = argparse.ArgumentParser(add_help=False)
    rule_parser.add_argument("--port", type=int, required=True, help="Port number")
    rule_parser.add_argument("--protocol", choices=["tcp", "udp"], default="tcp", help="Protocol")
    rule_parser.add_argument("--from-ip", default=None, help="Optional source IP/network")

    ufw_sub.add_parser("allow", parents=[rule_parser], help="Allow traffic on a port")
    ufw_sub.add_parser("deny", parents=[rule_parser], help="Deny traffic on a port")
    ufw_sub.add_parser("delete-allow", parents=[rule_parser], help="Delete allow rule")
    ufw_sub.add_parser("delete-deny", parents=[rule_parser], help="Delete deny rule")

    app_parser = argparse.ArgumentParser(add_help=False)
    app_parser.add_argument("--app", required=True, help="UFW application profile name")
    ufw_sub.add_parser("allow-app", parents=[app_parser], help="Allow app profile")
    ufw_sub.add_parser("deny-app", parents=[app_parser], help="Deny app profile")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "detect":
        return cmd_detect()
    if args.command == "status":
        return cmd_status()
    if args.command == "flush":
        return cmd_flush()
    if args.command == "protect":
        return cmd_protect(args.my_ip)
    if args.command == "allow-my-ip":
        return cmd_allow_my_ip(args.my_ip)
    if args.command == "monitor":
        return cmd_monitor(
            my_ip=args.my_ip,
            interval=args.interval,
            auto_protect=args.auto_protect,
            verbose=args.verbose,
        )
    if args.command == "ufw":
        return cmd_ufw(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
