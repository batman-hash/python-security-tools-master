#!/usr/bin/env python3
"""Network IP Logger — periodically ARP-scans the local network and logs
every device (IP, MAC, hostname, first-seen, last-seen) to a timestamped
log file and an SQLite database.

Usage
-----
  sudo python network_ip_logger.py                        # auto-detect subnet
  sudo python network_ip_logger.py -t 192.168.1.0/24      # explicit target
  sudo python network_ip_logger.py --interval 30           # scan every 30s
  sudo python network_ip_logger.py --log-dir /tmp/netlogs  # custom log dir

Requires: scapy  (pip install scapy)
Must run as root / with sudo for ARP scanning.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

try:
    import scapy.all as scapy
except ImportError:
    sys.exit("scapy is required: pip install scapy")

# ─── ANSI helpers ──────────────────────────────────────────────────────
_BOLD = "\033[1m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_RED = "\033[31m"
_DIM = "\033[2m"
_RESET = "\033[0m"
_CLEAR = "\033[2J\033[H"


# ─── network helpers ──────────────────────────────────────────────────

def detect_subnet() -> str:
    """Auto-detect the local /24 subnet from the default route interface."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        parts = local_ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"


def arp_scan(target: str) -> list[dict[str, str]]:
    """Send ARP requests and return list of {ip, mac} dicts."""
    arp = scapy.ARP(pdst=target)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    answered, _ = scapy.srp(broadcast / arp, timeout=2, verbose=False)

    results: list[dict[str, str]] = []
    for _, received in answered:
        results.append({"ip": received.psrc, "mac": received.hwsrc})
    return results


def resolve_hostname(ip: str) -> str:
    """Best-effort reverse DNS lookup."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# ─── database ─────────────────────────────────────────────────────────

def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac        TEXT PRIMARY KEY,
            ip         TEXT,
            hostname   TEXT,
            first_seen TEXT,
            last_seen  TEXT,
            seen_count INTEGER DEFAULT 1
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time  TEXT,
            ip         TEXT,
            mac        TEXT,
            hostname   TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS traffic_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp  TEXT,
            src_ip     TEXT,
            dst_ip     TEXT,
            protocol   TEXT,
            length     INTEGER,
            info       TEXT
        )
    """)
    conn.commit()
    return conn


def upsert_device(conn: sqlite3.Connection, ip: str, mac: str,
                   hostname: str, now: str) -> bool:
    """Insert or update a device.  Returns True if this is a *new* device."""
    cur = conn.execute("SELECT mac FROM devices WHERE mac = ?", (mac,))
    exists = cur.fetchone() is not None

    if exists:
        conn.execute("""
            UPDATE devices
            SET ip = ?, hostname = ?, last_seen = ?, seen_count = seen_count + 1
            WHERE mac = ?
        """, (ip, hostname, now, mac))
    else:
        conn.execute("""
            INSERT INTO devices (mac, ip, hostname, first_seen, last_seen, seen_count)
            VALUES (?, ?, ?, ?, ?, 1)
        """, (mac, ip, hostname, now, now))

    conn.execute("""
        INSERT INTO scan_log (scan_time, ip, mac, hostname)
        VALUES (?, ?, ?, ?)
    """, (now, ip, mac, hostname))

    conn.commit()
    return not exists


# ─── log file writers ─────────────────────────────────────────────────

def append_to_log(log_path: Path, lines: list[str]) -> None:
    with log_path.open("a", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")


def write_csv_snapshot(csv_path: Path, conn: sqlite3.Connection) -> None:
    """Overwrite a CSV with the current device table."""
    cur = conn.execute(
        "SELECT ip, mac, hostname, first_seen, last_seen, seen_count "
        "FROM devices ORDER BY last_seen DESC"
    )
    rows = cur.fetchall()
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "mac", "hostname", "first_seen", "last_seen", "seen_count"])
        writer.writerows(rows)


# ─── tshark capture ───────────────────────────────────────────────────

class TsharkCapture:
    """Run tshark in the background, writing pcap + feeding parsed lines
    into the SQLite traffic_log table."""

    def __init__(self, log_dir: Path, interface: Optional[str],
                 conn: sqlite3.Connection) -> None:
        self.log_dir = log_dir
        self.interface = interface
        self.conn = conn
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._pkt_count = 0
        self._recent: list[dict[str, str]] = []  # last N parsed packets
        self._pcap_path = log_dir / "capture.pcap"
        self._traffic_log = log_dir / "traffic.log"

    @property
    def packet_count(self) -> int:
        with self._lock:
            return self._pkt_count

    @property
    def recent_packets(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self._recent)

    def start(self) -> None:
        if shutil.which("tshark") is None:
            return
        cmd = [
            "tshark",
            "-l",                       # line-buffered
            "-T", "fields",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "_ws.col.Protocol",
            "-e", "frame.len",
            "-e", "_ws.col.Info",
            "-E", "separator=|",
            "-E", "quote=n",
            "-w", str(self._pcap_path),  # also write raw pcap
        ]
        if self.interface:
            cmd += ["-i", self.interface]
        try:
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
        except Exception:
            return
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass

    def _reader(self) -> None:
        assert self._proc and self._proc.stdout
        try:
            for raw_line in self._proc.stdout:
                if self._stop.is_set():
                    break
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split("|", 5)
                if len(parts) < 6:
                    parts += [""] * (6 - len(parts))
                ts, src, dst, proto, length, info = parts
                now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                pkt = {
                    "time": ts.strip() or now,
                    "src": src.strip(),
                    "dst": dst.strip(),
                    "proto": proto.strip(),
                    "len": length.strip(),
                    "info": info.strip()[:120],
                }
                with self._lock:
                    self._pkt_count += 1
                    self._recent.append(pkt)
                    if len(self._recent) > 15:
                        self._recent.pop(0)
                # write to db and text log
                try:
                    self.conn.execute(
                        "INSERT INTO traffic_log "
                        "(timestamp, src_ip, dst_ip, protocol, length, info) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (now, pkt["src"], pkt["dst"], pkt["proto"],
                         int(pkt["len"]) if pkt["len"].isdigit() else 0,
                         pkt["info"]),
                    )
                    self.conn.commit()
                except Exception:
                    pass
                try:
                    with self._traffic_log.open("a") as f:
                        f.write(f"{now}  {pkt['src']:>15} -> {pkt['dst']:<15} "
                                f"{pkt['proto']:<8} {pkt['len']:>6}  {pkt['info']}\n")
                except Exception:
                    pass
        except Exception:
            pass


# ─── display ──────────────────────────────────────────────────────────

def _pad(text: str, width: int) -> str:
    return text[:width].ljust(width)


def print_dashboard(scan_num: int, target: str, devices: list[dict],
                    new_devices: list[str], conn: sqlite3.Connection,
                    start_time: float,
                    tshark: Optional[TsharkCapture] = None) -> None:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    uptime = int(time.time() - start_time)
    m, s = divmod(uptime, 60)
    h, m = divmod(m, 60)

    total_known = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]

    sys.stdout.write(_CLEAR)
    print(f"{_BOLD}{_CYAN}╔══════════════════════════════════════════════════════════════╗{_RESET}")
    print(f"{_BOLD}{_CYAN}║  NETWORK IP LOGGER — MONITOR MODE                           ║{_RESET}")
    print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")
    print(f"{_CYAN}║{_RESET}  Time       : {now}                              {_CYAN}║{_RESET}")
    print(f"{_CYAN}║{_RESET}  Uptime     : {h:02d}:{m:02d}:{s:02d}                                      {_CYAN}║{_RESET}")
    print(f"{_CYAN}║{_RESET}  Target     : {_pad(target, 46)}{_CYAN}║{_RESET}")
    print(f"{_CYAN}║{_RESET}  Scan #     : {scan_num:<46}{_CYAN}║{_RESET}")
    print(f"{_CYAN}║{_RESET}  Online now : {len(devices):<10} Total known : {total_known:<21}{_CYAN}║{_RESET}")
    print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")
    print(f"{_CYAN}║{_RESET}  {'IP':<17} {'MAC':<20} {'Hostname':<21} {_CYAN}║{_RESET}")
    print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")

    for d in sorted(devices, key=lambda x: list(map(int, x["ip"].split(".")))):
        ip_s = _pad(d["ip"], 17)
        mac_s = _pad(d["mac"], 20)
        host_s = _pad(d.get("hostname", ""), 21)
        marker = f" {_GREEN}NEW{_RESET}" if d["mac"] in new_devices else ""
        print(f"{_CYAN}║{_RESET}  {ip_s}{mac_s}{host_s}{marker}{_CYAN}║{_RESET}" if not marker
              else f"{_CYAN}║{_RESET}  {ip_s}{mac_s}{host_s}{marker} {_CYAN}║{_RESET}")

    # ── tshark traffic section ──
    if tshark:
        print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")
        print(f"{_CYAN}║{_RESET}  {_BOLD}Live Traffic (tshark){_RESET}   packets: {tshark.packet_count:<23}{_CYAN}║{_RESET}")
        print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")
        recent = tshark.recent_packets
        if recent:
            for p in recent[-8:]:
                src = _pad(p['src'], 15)
                dst = _pad(p['dst'], 15)
                proto = _pad(p['proto'], 6)
                ln = p['len'].rjust(5)
                line = f"{src}→{dst} {proto} {ln}"
                print(f"{_CYAN}║{_RESET}  {_DIM}{_pad(line, 58)}{_RESET}{_CYAN}║{_RESET}")
        else:
            print(f"{_CYAN}║{_RESET}  {_DIM}(waiting for packets…){' ' * 38}{_RESET}{_CYAN}║{_RESET}")

    print(f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}")
    if new_devices:
        print(f"{_CYAN}║{_RESET}  {_GREEN}+{len(new_devices)} new device(s) discovered this scan{_RESET}{' ' * max(0, 27 - len(str(len(new_devices))))}{_CYAN}║{_RESET}")
    print(f"{_CYAN}║{_RESET}  {_YELLOW}Press Ctrl+C to stop{_RESET}                                      {_CYAN}║{_RESET}")
    print(f"{_BOLD}{_CYAN}╚══════════════════════════════════════════════════════════════╝{_RESET}")
    sys.stdout.flush()


# ─── main loop ────────────────────────────────────────────────────────

def run(target: str, interval: int, log_dir: Path,
        tshark_iface: Optional[str] = None,
        enable_tshark: bool = True) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    db_path = log_dir / "network_devices.db"
    log_path = log_dir / "network_ip.log"
    csv_path = log_dir / "network_devices.csv"

    conn = init_db(db_path)
    scan_num = 0
    start_time = time.time()

    # start tshark background capture
    tshark: Optional[TsharkCapture] = None
    if enable_tshark and shutil.which("tshark"):
        tshark = TsharkCapture(log_dir, tshark_iface, conn)
        tshark.start()
        print(f"{_CYAN}[*] tshark capture started → {log_dir / 'capture.pcap'}{_RESET}")
        print(f"{_CYAN}[*] traffic log → {log_dir / 'traffic.log'}{_RESET}")
    elif enable_tshark:
        print(f"{_YELLOW}[!] tshark not found — traffic capture disabled{_RESET}")

    print(f"{_CYAN}[*] Logging to {log_dir}{_RESET}")
    print(f"{_CYAN}[*] Target: {target}   Interval: {interval}s{_RESET}")
    print(f"{_CYAN}[*] Starting scan loop…{_RESET}\n")

    try:
        while True:
            scan_num += 1
            now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            devices = arp_scan(target)

            log_lines = [f"--- Scan #{scan_num} at {now} — {len(devices)} device(s) ---"]
            new_macs: list[str] = []

            for d in devices:
                d["hostname"] = resolve_hostname(d["ip"])
                is_new = upsert_device(conn, d["ip"], d["mac"], d["hostname"], now)
                if is_new:
                    new_macs.append(d["mac"])
                status = "NEW" if is_new else "seen"
                log_lines.append(
                    f"  [{status:4s}] {d['ip']:<17} {d['mac']:<20} {d['hostname']}"
                )

            append_to_log(log_path, log_lines)
            write_csv_snapshot(csv_path, conn)
            print_dashboard(scan_num, target, devices, new_macs, conn,
                            start_time, tshark)

            time.sleep(interval)

    except KeyboardInterrupt:
        print(f"\n{_YELLOW}[*] Stopped. Logs saved in {log_dir}{_RESET}")
    finally:
        if tshark:
            tshark.stop()
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan the local network and log IPs, MACs, hostnames with timestamps"
    )
    parser.add_argument(
        "-t", "--target",
        default=None,
        help="Target subnet (e.g. 192.168.1.0/24). Auto-detected if omitted.",
    )
    parser.add_argument(
        "--interval", type=int, default=60,
        help="Seconds between scans (default: 60)",
    )
    parser.add_argument(
        "--log-dir", default="network_logs",
        help="Directory for log/db/csv output (default: network_logs)",
    )
    parser.add_argument(
        "--iface", default=None,
        help="Network interface for tshark capture (e.g. eth0). Auto if omitted.",
    )
    parser.add_argument(
        "--no-tshark", action="store_true",
        help="Disable tshark traffic capture.",
    )
    args = parser.parse_args()

    target = args.target or detect_subnet()
    run(target, args.interval, Path(args.log_dir),
        tshark_iface=args.iface, enable_tshark=not args.no_tshark)


if __name__ == "__main__":
    main()
