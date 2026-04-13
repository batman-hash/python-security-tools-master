#!/usr/bin/env python3
"""Simple Linux UFW firewall controller for ports and app profiles."""

import argparse
import os
import platform
import shlex
import subprocess
import sys
from typing import List


def run_ufw(args: List[str], use_sudo: bool = False) -> int:
    cmd = ["ufw"] + args
    if use_sudo:
        cmd = ["sudo"] + cmd

    print("Running:", " ".join(shlex.quote(part) for part in cmd))
    result = subprocess.run(cmd, text=True, capture_output=True)

    if result.stdout:
        print(result.stdout.strip())
    if result.stderr:
        print(result.stderr.strip(), file=sys.stderr)

    return result.returncode


def build_rule(action: List[str], port: int, protocol: str, from_ip: str | None) -> List[str]:
    if from_ip:
        return action + ["from", from_ip, "to", "any", "port", str(port), "proto", protocol]
    return action + [f"{port}/{protocol}"]


def ensure_linux() -> None:
    if platform.system().lower() != "linux":
        raise RuntimeError("This script currently supports Linux only (UFW).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Control Linux firewall ports/apps with UFW")
    parser.add_argument(
        "--sudo",
        action="store_true",
        help="Prefix UFW commands with sudo",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="Show firewall status")
    subparsers.add_parser("enable", help="Enable UFW")
    subparsers.add_parser("disable", help="Disable UFW")
    subparsers.add_parser("list-apps", help="List available app profiles")

    rule_parser = argparse.ArgumentParser(add_help=False)
    rule_parser.add_argument("--port", type=int, required=True, help="Port number")
    rule_parser.add_argument(
        "--protocol",
        choices=["tcp", "udp"],
        default="tcp",
        help="Protocol (default: tcp)",
    )
    rule_parser.add_argument(
        "--from-ip",
        default=None,
        help="Optional source IP/network, e.g. 192.168.1.0/24",
    )

    subparsers.add_parser("allow", parents=[rule_parser], help="Allow traffic on a port")
    subparsers.add_parser("deny", parents=[rule_parser], help="Deny traffic on a port")
    subparsers.add_parser("delete-allow", parents=[rule_parser], help="Delete an allow rule")
    subparsers.add_parser("delete-deny", parents=[rule_parser], help="Delete a deny rule")

    app_parser = argparse.ArgumentParser(add_help=False)
    app_parser.add_argument("--app", required=True, help="UFW application profile name")
    subparsers.add_parser("allow-app", parents=[app_parser], help="Allow an app profile")
    subparsers.add_parser("deny-app", parents=[app_parser], help="Deny an app profile")

    args = parser.parse_args()

    try:
        ensure_linux()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not args.sudo and os.geteuid() != 0:
        print(
            "Warning: Not running as root. Use --sudo or run as root if commands fail.",
            file=sys.stderr,
        )

    if args.command == "status":
        return run_ufw(["status", "verbose"], args.sudo)
    if args.command == "enable":
        return run_ufw(["--force", "enable"], args.sudo)
    if args.command == "disable":
        return run_ufw(["disable"], args.sudo)
    if args.command == "list-apps":
        return run_ufw(["app", "list"], args.sudo)

    if args.command == "allow":
        return run_ufw(build_rule(["allow"], args.port, args.protocol, args.from_ip), args.sudo)
    if args.command == "deny":
        return run_ufw(build_rule(["deny"], args.port, args.protocol, args.from_ip), args.sudo)
    if args.command == "delete-allow":
        return run_ufw(build_rule(["delete", "allow"], args.port, args.protocol, args.from_ip), args.sudo)
    if args.command == "delete-deny":
        return run_ufw(build_rule(["delete", "deny"], args.port, args.protocol, args.from_ip), args.sudo)

    if args.command == "allow-app":
        return run_ufw(["allow", args.app], args.sudo)
    if args.command == "deny-app":
        return run_ufw(["deny", args.app], args.sudo)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
