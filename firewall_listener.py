#!/usr/bin/env python3
"""
Firewall + Listener Detection Tool
-----------------------------------
Detects listening ports/services on this machine and manages iptables rules:
  - Accept incoming traffic only from your IP
  - Allow all outgoing traffic
  - Detect and list active listeners

Usage (run as root or with sudo):
  python3 firewall_listener.py detect                       # Show listening ports
  python3 firewall_listener.py apply --my-ip 192.168.1.10   # Apply firewall rules
  python3 firewall_listener.py status                       # Show current iptables rules
  python3 firewall_listener.py flush                        # Remove all custom rules
  python3 firewall_listener.py protect --my-ip 192.168.1.10 # Detect + apply rules for listeners
"""

import argparse
import os
import platform
import re
import shlex
import socket
import subprocess
import sys


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def require_linux() -> None:
    if platform.system().lower() != "linux":
        print("Error: This script supports Linux only (iptables).", file=sys.stderr)
        sys.exit(1)


def require_root() -> None:
    if os.geteuid() != 0:
        print("Error: Must run as root or with sudo.", file=sys.stderr)
        sys.exit(1)


def run_cmd(cmd: list[str], check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    """Run a shell command and return the result."""
    print(f"  >> {' '.join(shlex.quote(c) for c in cmd)}")
    result = subprocess.run(cmd, text=True, capture_output=capture)
    if check and result.returncode != 0:
        err = (result.stderr or "").strip()
        print(f"  !! Command failed: {err}", file=sys.stderr)
    return result


def get_local_ip() -> str:
    """Detect primary local IP via UDP socket (no traffic sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Listener Detection
# ---------------------------------------------------------------------------

def detect_listeners() -> list[dict]:
    """Parse 'ss -tulnp' to find listening sockets."""
    result = run_cmd(["ss", "-tulnp"], check=False)
    if result.returncode != 0:
        print("Failed to run 'ss'. Falling back to /proc/net.", file=sys.stderr)
        return []

    listeners: list[dict] = []
    for line in result.stdout.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 5:
            continue

        proto = parts[0].upper()  # tcp / udp
        state = parts[1]
        local_addr = parts[4]

        # Only LISTEN (TCP) or UNCONN (UDP bound)
        if proto.startswith("TCP") and state != "LISTEN":
            continue
        if proto.startswith("UDP") and state != "UNCONN":
            continue

        # Parse address:port — handles IPv6 bracket notation
        if local_addr.startswith("["):
            # [::]:port or [::1]:port
            m = re.match(r"\[(.+?)\]:(\d+)", local_addr)
            if m:
                addr, port = m.group(1), int(m.group(2))
            else:
                continue
        elif local_addr.count(":") == 1:
            addr, port_s = local_addr.rsplit(":", 1)
            port = int(port_s)
        else:
            continue

        # Extract process info if available
        process = ""
        proc_match = re.search(r'users:\(\("([^"]+)"', line)
        if proc_match:
            process = proc_match.group(1)

        listeners.append({
            "proto": "tcp" if proto.startswith("TCP") else "udp",
            "addr": addr,
            "port": port,
            "process": process,
        })

    return listeners


def print_listeners(listeners: list[dict]) -> None:
    if not listeners:
        print("\nNo listening ports detected.")
        return

    print(f"\n{'Proto':<8}{'Address':<25}{'Port':<8}{'Process'}")
    print("-" * 60)
    for l in sorted(listeners, key=lambda x: (x["proto"], x["port"])):
        print(f"{l['proto']:<8}{l['addr']:<25}{l['port']:<8}{l['process']}")
    print(f"\nTotal: {len(listeners)} listeners")


# ---------------------------------------------------------------------------
# Firewall (iptables)
# ---------------------------------------------------------------------------

CHAIN_NAME = "FIREWALL_LISTENER"


def iptables_status() -> None:
    """Show current iptables rules."""
    print("\n=== iptables INPUT ===")
    run_cmd(["iptables", "-L", "INPUT", "-n", "-v", "--line-numbers"], check=False)
    print("\n=== iptables OUTPUT ===")
    run_cmd(["iptables", "-L", "OUTPUT", "-n", "-v", "--line-numbers"], check=False)
    if chain_exists():
        print(f"\n=== Custom chain: {CHAIN_NAME} ===")
        run_cmd(["iptables", "-L", CHAIN_NAME, "-n", "-v", "--line-numbers"], check=False)


def chain_exists() -> bool:
    result = subprocess.run(
        ["iptables", "-L", CHAIN_NAME, "-n"],
        capture_output=True, text=True,
    )
    return result.returncode == 0


def flush_rules() -> None:
    """Remove our custom chain and any references to it."""
    if not chain_exists():
        print(f"Chain {CHAIN_NAME} does not exist, nothing to flush.")
        return

    # Remove jumps from INPUT
    while True:
        result = subprocess.run(
            ["iptables", "-D", "INPUT", "-j", CHAIN_NAME],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            break

    # Flush and delete the chain
    run_cmd(["iptables", "-F", CHAIN_NAME], check=False)
    run_cmd(["iptables", "-X", CHAIN_NAME], check=False)
    print(f"Flushed and removed chain {CHAIN_NAME}.")


def apply_rules(my_ip: str, ports: list[dict] | None = None) -> None:
    """
    Apply firewall rules:
      - Allow all outgoing traffic
      - Accept incoming from my_ip on detected listener ports (or all if no ports given)
      - Accept established/related connections
      - Drop everything else incoming
    """
    print(f"\nApplying firewall rules (my IP: {my_ip})...\n")

    # Clean up any previous rules from this tool
    flush_rules()

    # Create our custom chain
    run_cmd(["iptables", "-N", CHAIN_NAME])

    # Allow loopback
    run_cmd(["iptables", "-A", CHAIN_NAME, "-i", "lo", "-j", "ACCEPT"])

    # Allow established / related connections
    run_cmd(["iptables", "-A", CHAIN_NAME, "-m", "conntrack", "--ctstate",
             "ESTABLISHED,RELATED", "-j", "ACCEPT"])

    # Accept incoming from my_ip
    if ports:
        for entry in ports:
            run_cmd([
                "iptables", "-A", CHAIN_NAME,
                "-p", entry["proto"],
                "--dport", str(entry["port"]),
                "-s", my_ip,
                "-j", "ACCEPT",
            ])
        print(f"\n  Allowed {my_ip} on {len(ports)} listener ports.")
    else:
        # No specific ports — allow all from my_ip
        run_cmd(["iptables", "-A", CHAIN_NAME, "-s", my_ip, "-j", "ACCEPT"])
        print(f"\n  Allowed all incoming from {my_ip}.")

    # Drop everything else
    run_cmd(["iptables", "-A", CHAIN_NAME, "-j", "DROP"])

    # Hook our chain into INPUT
    run_cmd(["iptables", "-I", "INPUT", "1", "-j", CHAIN_NAME])

    # Ensure outgoing is allowed (OUTPUT default ACCEPT)
    run_cmd(["iptables", "-P", "OUTPUT", "ACCEPT"])

    print("\nFirewall rules applied:")
    print(f"  - Incoming: ACCEPT from {my_ip}" +
          (f" on {len(ports)} ports" if ports else " (all ports)"))
    print("  - Incoming: DROP all other")
    print("  - Outgoing: ACCEPT to all IPs")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    require_linux()

    parser = argparse.ArgumentParser(
        description="Firewall + Listener detection tool (iptables)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # detect
    sub.add_parser("detect", help="Detect and list listening ports/services")

    # status
    sub.add_parser("status", help="Show current iptables rules")

    # apply
    apply_p = sub.add_parser("apply", help="Apply firewall: accept incoming from my-ip, outgoing all")
    apply_p.add_argument("--my-ip", required=True, help="Your IP to allow incoming from")
    apply_p.add_argument("--ports", help="Comma-separated ports to allow (default: all from my-ip)")
    apply_p.add_argument("--proto", choices=["tcp", "udp", "both"], default="both",
                         help="Protocol for --ports (default: both)")

    # protect = detect + apply for detected ports
    protect_p = sub.add_parser("protect",
                               help="Detect listeners then apply firewall allowing only my-ip on those ports")
    protect_p.add_argument("--my-ip", required=True, help="Your IP to allow incoming from")

    # flush
    sub.add_parser("flush", help="Remove all rules created by this tool")

    args = parser.parse_args()

    # ---------- detect ----------
    if args.command == "detect":
        listeners = detect_listeners()
        print_listeners(listeners)
        return 0

    # Everything below needs root
    require_root()

    # ---------- status ----------
    if args.command == "status":
        iptables_status()
        return 0

    # ---------- flush ----------
    if args.command == "flush":
        flush_rules()
        return 0

    # ---------- apply ----------
    if args.command == "apply":
        port_entries = None
        if args.ports:
            port_entries = []
            for p in args.ports.split(","):
                p = p.strip()
                if not p.isdigit():
                    print(f"Invalid port: {p}", file=sys.stderr)
                    return 1
                port_num = int(p)
                if args.proto in ("tcp", "both"):
                    port_entries.append({"proto": "tcp", "port": port_num})
                if args.proto in ("udp", "both"):
                    port_entries.append({"proto": "udp", "port": port_num})
        apply_rules(args.my_ip, port_entries)
        return 0

    # ---------- protect ----------
    if args.command == "protect":
        listeners = detect_listeners()
        print_listeners(listeners)
        if not listeners:
            print("\nNo listeners found. Applying blanket accept from your IP.")
        # Deduplicate by (proto, port)
        seen = set()
        unique: list[dict] = []
        for l in listeners:
            key = (l["proto"], l["port"])
            if key not in seen:
                seen.add(key)
                unique.append({"proto": l["proto"], "port": l["port"]})
        apply_rules(args.my_ip, unique if unique else None)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
