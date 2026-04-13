#!/usr/bin/env python3
"""
PF (Packet Filter) Firewall Manager
------------------------------------
Full command set for managing PF firewall (BSD / macOS).
Generates pf.conf rules and controls pfctl.

Usage (run as root):
  python3 pf_firewall.py status
  python3 pf_firewall.py enable
  python3 pf_firewall.py disable
  python3 pf_firewall.py show-rules
  python3 pf_firewall.py show-nat
  python3 pf_firewall.py show-states
  python3 pf_firewall.py show-info
  python3 pf_firewall.py show-tables
  python3 pf_firewall.py flush-rules
  python3 pf_firewall.py flush-states
  python3 pf_firewall.py flush-all
  python3 pf_firewall.py load --file /etc/pf.conf
  python3 pf_firewall.py test --file /etc/pf.conf
  python3 pf_firewall.py allow --my-ip 192.168.1.10 --ports 22,80,443
  python3 pf_firewall.py block --ip 10.0.0.5
  python3 pf_firewall.py block-port --port 8080
  python3 pf_firewall.py nat --ext-if en0 --int-net 192.168.1.0/24
  python3 pf_firewall.py rdr --ext-if en0 --ext-port 8080 --int-ip 192.168.1.100 --int-port 80
  python3 pf_firewall.py table-add --table blocklist --ip 10.0.0.5
  python3 pf_firewall.py table-del --table blocklist --ip 10.0.0.5
  python3 pf_firewall.py table-show --table blocklist
  python3 pf_firewall.py generate --my-ip 192.168.1.10 --ext-if en0 --out /etc/pf.conf
  python3 pf_firewall.py log --interface pflog0
"""

import argparse
import os
import shlex
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def require_root() -> None:
    if os.geteuid() != 0:
        print("Error: Must run as root or with sudo.", file=sys.stderr)
        sys.exit(1)


def run(cmd: list[str], check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    print(f"  >> {' '.join(shlex.quote(c) for c in cmd)}")
    result = subprocess.run(cmd, text=True, capture_output=capture)
    if result.stdout:
        print(result.stdout.rstrip())
    if result.stderr:
        print(result.stderr.rstrip(), file=sys.stderr)
    if check and result.returncode != 0:
        print(f"  !! Command failed (exit {result.returncode})", file=sys.stderr)
    return result


def pfctl(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return run(["pfctl"] + list(args), check=check)


# ---------------------------------------------------------------------------
# Status / Info commands
# ---------------------------------------------------------------------------

def cmd_status() -> int:
    """Show PF enabled/disabled status."""
    pfctl("-s", "info", check=False)
    return 0


def cmd_enable() -> int:
    """Enable PF."""
    require_root()
    pfctl("-e", check=False)
    print("\nPF enabled.")
    return 0


def cmd_disable() -> int:
    """Disable PF."""
    require_root()
    pfctl("-d", check=False)
    print("\nPF disabled.")
    return 0


def cmd_show_rules() -> int:
    """Show active filter rules."""
    pfctl("-s", "rules", check=False)
    return 0


def cmd_show_nat() -> int:
    """Show active NAT/RDR rules."""
    pfctl("-s", "nat", check=False)
    return 0


def cmd_show_states() -> int:
    """Show active state table (connections)."""
    pfctl("-s", "states", check=False)
    return 0


def cmd_show_info() -> int:
    """Show PF statistics and counters."""
    pfctl("-s", "info", check=False)
    print()
    pfctl("-s", "memory", check=False)
    print()
    pfctl("-s", "timeouts", check=False)
    return 0


def cmd_show_tables() -> int:
    """Show all PF tables."""
    pfctl("-s", "Tables", check=False)
    return 0


# ---------------------------------------------------------------------------
# Flush commands
# ---------------------------------------------------------------------------

def cmd_flush_rules() -> int:
    """Flush all filter rules."""
    require_root()
    pfctl("-F", "rules", check=False)
    print("Flushed all filter rules.")
    return 0


def cmd_flush_states() -> int:
    """Flush the state table."""
    require_root()
    pfctl("-F", "states", check=False)
    print("Flushed state table.")
    return 0


def cmd_flush_all() -> int:
    """Flush everything: rules, nat, states, tables."""
    require_root()
    pfctl("-F", "all", check=False)
    print("Flushed all PF rules, NAT, states, and tables.")
    return 0


# ---------------------------------------------------------------------------
# Load / Test rules file
# ---------------------------------------------------------------------------

def cmd_load(args: argparse.Namespace) -> int:
    """Load a pf.conf file into PF."""
    require_root()
    conf = args.file
    if not Path(conf).is_file():
        print(f"Error: File not found: {conf}", file=sys.stderr)
        return 1
    pfctl("-f", conf)
    print(f"Loaded rules from {conf}")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """Test/parse a pf.conf without loading it."""
    conf = args.file
    if not Path(conf).is_file():
        print(f"Error: File not found: {conf}", file=sys.stderr)
        return 1
    result = pfctl("-n", "-f", conf, check=False)
    if result.returncode == 0:
        print(f"\n{conf} — syntax OK")
    else:
        print(f"\n{conf} — syntax errors found")
    return result.returncode


# ---------------------------------------------------------------------------
# Quick rule commands (anchor-based for safe add/remove)
# ---------------------------------------------------------------------------

ANCHOR = "pf_firewall_tool"


def _load_anchor_rules(rules: str) -> int:
    """Load rules into our named anchor."""
    require_root()
    result = subprocess.run(
        ["pfctl", "-a", ANCHOR, "-f", "-"],
        input=rules, text=True, capture_output=True,
    )
    if result.returncode != 0:
        print(f"  !! {result.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"  Loaded rules into anchor '{ANCHOR}'")
    return 0


def cmd_allow(args: argparse.Namespace) -> int:
    """Allow incoming from my-ip on specified ports, block rest."""
    require_root()
    my_ip = args.my_ip
    lines = [
        "# Auto-generated allow rules",
        "pass in quick from lo0",
        "pass in quick inet proto tcp from any to any flags S/SA keep state"
        " (if-bound) modulate state",  # established
    ]

    if args.ports:
        for p in args.ports.split(","):
            p = p.strip()
            lines.append(f"pass in quick proto tcp from {my_ip} to any port {p}")
            lines.append(f"pass in quick proto udp from {my_ip} to any port {p}")
        print(f"  Allowing {my_ip} on ports: {args.ports}")
    else:
        lines.append(f"pass in quick from {my_ip}")
        print(f"  Allowing all incoming from {my_ip}")

    lines.append("pass out all keep state")
    lines.append("block in all")

    return _load_anchor_rules("\n".join(lines) + "\n")


def cmd_block_ip(args: argparse.Namespace) -> int:
    """Block all traffic from a specific IP."""
    require_root()
    ip = args.ip
    log = "log" if args.log else ""
    rule = f"block in {log} quick from {ip} to any\n"
    print(f"  Blocking IP: {ip}")
    return _load_anchor_rules(rule)


def cmd_block_port(args: argparse.Namespace) -> int:
    """Block incoming traffic on a port."""
    require_root()
    port = args.port
    proto = args.proto
    log = "log" if args.log else ""

    rules = []
    if proto in ("tcp", "both"):
        rules.append(f"block in {log} quick proto tcp from any to any port {port}")
    if proto in ("udp", "both"):
        rules.append(f"block in {log} quick proto udp from any to any port {port}")

    print(f"  Blocking port {port} ({proto})")
    return _load_anchor_rules("\n".join(rules) + "\n")


# ---------------------------------------------------------------------------
# NAT / RDR (port forwarding)
# ---------------------------------------------------------------------------

def cmd_nat(args: argparse.Namespace) -> int:
    """Add NAT rule for internal network."""
    require_root()
    ext_if = args.ext_if
    int_net = args.int_net
    rule = f"nat on {ext_if} from {int_net} to any -> ({ext_if})\n"
    print(f"  NAT: {int_net} -> {ext_if}")
    return _load_anchor_rules(rule)


def cmd_rdr(args: argparse.Namespace) -> int:
    """Add port redirect (port forwarding) rule."""
    require_root()
    ext_if = args.ext_if
    ext_port = args.ext_port
    int_ip = args.int_ip
    int_port = args.int_port
    proto = args.proto

    rules = []
    if proto in ("tcp", "both"):
        rules.append(
            f"rdr on {ext_if} proto tcp from any to ({ext_if}) "
            f"port {ext_port} -> {int_ip} port {int_port}"
        )
    if proto in ("udp", "both"):
        rules.append(
            f"rdr on {ext_if} proto udp from any to ({ext_if}) "
            f"port {ext_port} -> {int_ip} port {int_port}"
        )

    print(f"  RDR: {ext_if}:{ext_port} -> {int_ip}:{int_port} ({proto})")
    return _load_anchor_rules("\n".join(rules) + "\n")


# ---------------------------------------------------------------------------
# Table management
# ---------------------------------------------------------------------------

def cmd_table_add(args: argparse.Namespace) -> int:
    """Add an IP to a PF table."""
    require_root()
    pfctl("-t", args.table, "-T", "add", args.ip)
    return 0


def cmd_table_del(args: argparse.Namespace) -> int:
    """Delete an IP from a PF table."""
    require_root()
    pfctl("-t", args.table, "-T", "delete", args.ip)
    return 0


def cmd_table_show(args: argparse.Namespace) -> int:
    """Show contents of a PF table."""
    pfctl("-t", args.table, "-T", "show", check=False)
    return 0


def cmd_table_flush(args: argparse.Namespace) -> int:
    """Flush all entries from a PF table."""
    require_root()
    pfctl("-t", args.table, "-T", "flush")
    return 0


# ---------------------------------------------------------------------------
# Generate full pf.conf
# ---------------------------------------------------------------------------

def cmd_generate(args: argparse.Namespace) -> int:
    """Generate a complete pf.conf file."""
    my_ip = args.my_ip
    ext_if = args.ext_if
    int_net = args.int_net
    out = args.out

    allowed_ports = ""
    if args.ports:
        port_list = ", ".join(p.strip() for p in args.ports.split(","))
        allowed_ports = f"allowed_ports = \"{{ {port_list} }}\""

    conf = textwrap.dedent(f"""\
    # =========================================================================
    # pf.conf — Generated by pf_firewall.py on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    # =========================================================================

    # --- Macros ---
    ext_if = "{ext_if}"
    my_ip = "{my_ip}"
    {f'int_net = "{int_net}"' if int_net else '# int_net = "192.168.1.0/24"'}
    {allowed_ports if allowed_ports else '# allowed_ports = "{{ 22, 80, 443 }}"'}

    # --- Tables ---
    table <blocklist> persist
    table <bruteforce> persist

    # --- Options ---
    set block-policy drop
    set loginterface $ext_if
    set skip on lo0
    set optimization normal
    set state-policy if-bound

    # --- Scrub ---
    match in all scrub (no-df max-mss 1440)

    # --- NAT ---
    {f'nat on $ext_if from $int_net to any -> ($ext_if)' if int_net else '# nat on $ext_if from $int_net to any -> ($ext_if)'}

    # --- Anchors (for dynamic rules) ---
    anchor "{ANCHOR}"
    load anchor "{ANCHOR}" from "/etc/pf.anchors/{ANCHOR}"

    # --- Filter Rules ---

    # Block everything by default
    block in log all
    block out log all

    # Allow loopback
    pass quick on lo0

    # Block known bad IPs
    block in quick on $ext_if from <blocklist> to any
    block in quick on $ext_if from <bruteforce> to any

    # Anti-spoof
    antispoof quick for $ext_if

    # Allow all outgoing + keep state
    pass out on $ext_if all keep state

    # Allow incoming from my IP
    {f'pass in on $ext_if proto tcp from $my_ip to any port $allowed_ports keep state' if allowed_ports else 'pass in on $ext_if from $my_ip to any keep state'}
    {f'pass in on $ext_if proto udp from $my_ip to any port $allowed_ports keep state' if allowed_ports else ''}

    # Allow established connections back in
    pass in on $ext_if inet proto tcp from any to ($ext_if) flags S/SA keep state

    # ICMP (allow ping from my_ip)
    pass in on $ext_if inet proto icmp from $my_ip icmp-type echoreq keep state

    # SSH brute-force protection (optional — rate-limit new connections)
    # pass in on $ext_if proto tcp from any to ($ext_if) port 22 \\
    #     flags S/SA keep state \\
    #     (max-src-conn 5, max-src-conn-rate 3/30, overload <bruteforce> flush global)
    """).lstrip()

    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(conf, encoding="utf-8")
        print(f"Generated pf.conf -> {out}")
        print(f"  Test:  sudo pfctl -n -f {out}")
        print(f"  Load:  sudo pfctl -f {out}")
    else:
        print(conf)

    return 0


# ---------------------------------------------------------------------------
# Log monitoring
# ---------------------------------------------------------------------------

def cmd_log(args: argparse.Namespace) -> int:
    """Monitor PF log interface in real-time."""
    require_root()
    iface = args.interface
    print(f"Monitoring PF logs on {iface} (Ctrl+C to stop)...\n")
    try:
        run(["tcpdump", "-n", "-e", "-ttt", "-i", iface], check=False, capture=False)
    except KeyboardInterrupt:
        print("\nStopped log monitoring.")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="PF (Packet Filter) Firewall Manager — all commands",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- Info ---
    sub.add_parser("status", help="Show PF status")
    sub.add_parser("enable", help="Enable PF")
    sub.add_parser("disable", help="Disable PF")
    sub.add_parser("show-rules", help="Show active filter rules")
    sub.add_parser("show-nat", help="Show active NAT/RDR rules")
    sub.add_parser("show-states", help="Show connection state table")
    sub.add_parser("show-info", help="Show PF stats, memory, timeouts")
    sub.add_parser("show-tables", help="Show all PF tables")

    # --- Flush ---
    sub.add_parser("flush-rules", help="Flush all filter rules")
    sub.add_parser("flush-states", help="Flush state table")
    sub.add_parser("flush-all", help="Flush everything (rules, NAT, states)")

    # --- Load / Test ---
    p = sub.add_parser("load", help="Load a pf.conf file")
    p.add_argument("--file", required=True, help="Path to pf.conf")

    p = sub.add_parser("test", help="Test/parse a pf.conf (dry-run)")
    p.add_argument("--file", required=True, help="Path to pf.conf")

    # --- Quick rules ---
    p = sub.add_parser("allow", help="Allow incoming from my-ip, block rest")
    p.add_argument("--my-ip", required=True, help="Your IP to allow")
    p.add_argument("--ports", help="Comma-separated ports (default: all)")

    p = sub.add_parser("block", help="Block all traffic from an IP")
    p.add_argument("--ip", required=True, help="IP to block")
    p.add_argument("--log", action="store_true", help="Log blocked packets")

    p = sub.add_parser("block-port", help="Block incoming on a port")
    p.add_argument("--port", required=True, help="Port to block")
    p.add_argument("--proto", choices=["tcp", "udp", "both"], default="both")
    p.add_argument("--log", action="store_true", help="Log blocked packets")

    # --- NAT / RDR ---
    p = sub.add_parser("nat", help="Add NAT for internal network")
    p.add_argument("--ext-if", required=True, help="External interface (e.g. en0)")
    p.add_argument("--int-net", required=True, help="Internal network (e.g. 192.168.1.0/24)")

    p = sub.add_parser("rdr", help="Port redirect / forwarding")
    p.add_argument("--ext-if", required=True, help="External interface")
    p.add_argument("--ext-port", required=True, help="External port")
    p.add_argument("--int-ip", required=True, help="Internal destination IP")
    p.add_argument("--int-port", required=True, help="Internal destination port")
    p.add_argument("--proto", choices=["tcp", "udp", "both"], default="tcp")

    # --- Tables ---
    p = sub.add_parser("table-add", help="Add IP to a PF table")
    p.add_argument("--table", required=True, help="Table name")
    p.add_argument("--ip", required=True, help="IP to add")

    p = sub.add_parser("table-del", help="Delete IP from a PF table")
    p.add_argument("--table", required=True, help="Table name")
    p.add_argument("--ip", required=True, help="IP to remove")

    p = sub.add_parser("table-show", help="Show contents of a PF table")
    p.add_argument("--table", required=True, help="Table name")

    p = sub.add_parser("table-flush", help="Flush all entries from a PF table")
    p.add_argument("--table", required=True, help="Table name")

    # --- Generate ---
    p = sub.add_parser("generate", help="Generate a complete pf.conf file")
    p.add_argument("--my-ip", required=True, help="Your IP to allow incoming from")
    p.add_argument("--ext-if", required=True, help="External interface (e.g. en0, em0)")
    p.add_argument("--int-net", default="", help="Internal network for NAT (e.g. 192.168.1.0/24)")
    p.add_argument("--ports", help="Comma-separated allowed ports (default: all from my-ip)")
    p.add_argument("--out", help="Output file path (default: print to stdout)")

    # --- Log ---
    p = sub.add_parser("log", help="Monitor PF log in real-time")
    p.add_argument("--interface", default="pflog0", help="PF log interface (default: pflog0)")

    args = parser.parse_args()

    dispatch = {
        "status": lambda: cmd_status(),
        "enable": lambda: cmd_enable(),
        "disable": lambda: cmd_disable(),
        "show-rules": lambda: cmd_show_rules(),
        "show-nat": lambda: cmd_show_nat(),
        "show-states": lambda: cmd_show_states(),
        "show-info": lambda: cmd_show_info(),
        "show-tables": lambda: cmd_show_tables(),
        "flush-rules": lambda: cmd_flush_rules(),
        "flush-states": lambda: cmd_flush_states(),
        "flush-all": lambda: cmd_flush_all(),
        "load": lambda: cmd_load(args),
        "test": lambda: cmd_test(args),
        "allow": lambda: cmd_allow(args),
        "block": lambda: cmd_block_ip(args),
        "block-port": lambda: cmd_block_port(args),
        "nat": lambda: cmd_nat(args),
        "rdr": lambda: cmd_rdr(args),
        "table-add": lambda: cmd_table_add(args),
        "table-del": lambda: cmd_table_del(args),
        "table-show": lambda: cmd_table_show(args),
        "table-flush": lambda: cmd_table_flush(args),
        "generate": lambda: cmd_generate(args),
        "log": lambda: cmd_log(args),
    }

    handler = dispatch.get(args.command)
    if handler:
        return handler()

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
