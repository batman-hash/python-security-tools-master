#!/usr/bin/env python3
"""
Safe lab packet sender.
Only use against systems you own or have permission to test.
"""

import argparse
from scapy.all import IP, ICMP, send
from pynput import mouse

def on_move(x, y):
    print(f"Pointer moved to ({x}, {y})")

with mouse.Listener(on_move=on_move) as listener:
    listener.join()

def main():
    parser = argparse.ArgumentParser(desc#!/usr/bin/env python3

import os
import sys
import time
import socket
import shutil
import signal
from collections import deque

from scapy.all import sniff, IP, TCP, UDP, ICMP

running = True
stats = {
    "total": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "other": 0,
}
recent_packets = deque(maxlen=12)


def get_local_ip():
    """
    Get the primary local IP by opening a UDP socket.
    No packets are actually sent to the internet.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def clear_screen():
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


def move_cursor_home():
    sys.stdout.write("\033[H")
    sys.stdout.flush()


def hide_cursor():
    sys.stdout.write("\033[?25l")
    sys.stdout.flush()


def show_cursor():
    sys.stdout.write("\033[?25h")
    sys.stdout.flush()


def truncate(text, width):
    return text if len(text) <= width else text[: width - 3] + "..."


def format_packet(pkt):
    if IP not in pkt:
        return None

    ip = pkt[IP]
    src = ip.src
    dst = ip.dst

    if TCP in pkt:
        tcp = pkt[TCP]
        proto = "TCP"
        details = f"{src}:{tcp.sport} -> {dst}:{tcp.dport} flags={tcp.flags}"
    elif UDP in pkt:
        udp = pkt[UDP]
        proto = "UDP"
        details = f"{src}:{udp.sport} -> {dst}:{udp.dport}"
    elif ICMP in pkt:
        icmp = pkt[ICMP]
        proto = "ICMP"
        details = f"{src} -> {dst} type={icmp.type} code={icmp.code}"
    else:
        proto = "OTHER"
        details = f"{src} -> {dst} proto={ip.proto}"

    return proto, details


def process_packet(my_ip):
    def _handler(pkt):
        global stats

        if IP not in pkt:
            return

        ip = pkt[IP]

        # Only keep traffic to/from our IP
        if ip.src != my_ip and ip.dst != my_ip:
            return

        result = format_packet(pkt)
        if not result:
            return

        proto, details = result

        stats["total"] += 1
        if proto == "TCP":
            stats["tcp"] += 1
        elif proto == "UDP":
            stats["udp"] += 1
        elif proto == "ICMP":
            stats["icmp"] += 1
        else:
            stats["other"] += 1

        recent_packets.appendleft(details)

    return _handler


def draw_ui(my_ip, iface, packet_filter):
    term_width = shutil.get_terminal_size((100, 30)).columns
    lines = []

    lines.append("Scapy IP Filter Monitor")
    lines.append("=" * min(term_width, 80))
    lines.append(f"My IP       : {my_ip}")
    lines.append(f"Interface   : {iface if iface else 'default'}")
    lines.append(f"BPF filter  : {packet_filter}")
    lines.append("")
    lines.append(
        f"Packets: total={stats['total']}  tcp={stats['tcp']}  udp={stats['udp']}  icmp={stats['icmp']}  other={stats['other']}"
    )
    lines.append("")
    lines.append("Recent packets:")
    lines.append("-" * min(term_width, 80))

    if recent_packets:
        for item in list(recent_packets):
            lines.append(truncate(item, term_width))
    else:
        lines.append("Waiting for matching traffic...")

    output = "\n".join(lines)

    move_cursor_home()
    sys.stdout.write(output)
    sys.stdout.write("\n")
    sys.stdout.flush()


def stop_handler(signum, frame):
    global running
    running = False


def main():
    global running

    iface = sys.argv[1] if len(sys.argv) > 1 else None

    try:
        my_ip = get_local_ip()
    except Exception as e:
        print(f"Failed to detect local IP: {e}")
        sys.exit(1)

    # BPF filter to reduce captured traffic in kernel space
    packet_filter = f"ip and host {my_ip}"

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    clear_screen()
    hide_cursor()

    try:
        from threading import Thread

        sniffer = Thread(
            target=lambda: sniff(
                iface=iface,
                filter=packet_filter,
                prn=process_packet(my_ip),
                store=False,
                stop_filter=lambda _: not running,
            ),
            daemon=True,
        )
        sniffer.start()

        while running:
            draw_ui(my_ip, iface, packet_filter)
            time.sleep(0.5)

    except PermissionError:
        show_cursor()
        print("Permission denied. Run with sudo/root.")
        sys.exit(1)
    except Exception as e:
        show_cursor()
        print(f"Error: {e}")
        sys.exit(1)
    finally:
        show_cursor()
        print("\nStopped.")


if __name__ == "__main__":
    main()Target IP in your lab")
    args = parser.parse_args()

    pkt = IP(dst=args.target) / ICMP()
    print(f"[*] Sending 1 ICMP packet to {args.target}")
    send(pkt, verbose=False)
    print("[+] Done")

if __name__ == "__main__":
    main()