#!/usr/bin/env python3
"""Combined TLS rotating-cert server + client + monitor in one script.

Usage
-----
  python ssl_monitor.py server   [--host …] [--port …] [--cert-dir …] [--rotate-seconds …]
  python ssl_monitor.py client   [--host …] [--port …] [--ca-cert …] [--loop] [--interval …]
  python ssl_monitor.py monitor  [--host …] [--port …] [--cert-dir …] [--rotate-seconds …]
                                 [--probe-interval …]
  python ssl_monitor.py all      [--host …] [--port …] [--cert-dir …] [--rotate-seconds …]
                                 [--probe-interval …] [--client-interval …]

Modes
  server   — Run the TLS server only (identical to ssl_rotating_server.py).
  client   — Run the TLS client only (identical to ssl_rotating_client.py).
  monitor  — Launch the server *and* a client probe loop in the same
             process.  Prints a live status banner every probe cycle so you
             can watch certificate rotations happen in real time.
  all      — Launch server, client, AND monitor dashboard together in one
             process.  The client runs in a loop in a background thread
             while the monitor dashboard is displayed in the foreground.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path
from typing import Optional

# ─── certificate manager ──────────────────────────────────────────────

class CertManager:
    def __init__(self, cert_dir: Path, host_for_san: str = "localhost") -> None:
        self.cert_dir = cert_dir
        self.host_for_san = host_for_san
        self.ca_key = cert_dir / "ca_key.pem"
        self.ca_cert = cert_dir / "ca_cert.pem"
        self.server_key = cert_dir / "server_key.pem"
        self.server_csr = cert_dir / "server.csr"
        self.server_cert = cert_dir / "server_cert.pem"

        self._lock = threading.Lock()
        self._context: Optional[ssl.SSLContext] = None
        self._serial = "unknown"
        self._generated_at = "never"
        self._rotation_count = 0

    # ── public ──────────────────────────────────────────────────────

    def ensure_prerequisites(self) -> None:
        if shutil.which("openssl") is None:
            raise RuntimeError("openssl not found on PATH — install OpenSSL first.")
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        if not self.ca_key.exists() or not self.ca_cert.exists():
            self._generate_ca()

    def rotate(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".cnf") as tmp:
            cnf = Path(tmp.name)
            tmp.write(
                "[req]\n"
                "distinguished_name = dn\n"
                "prompt = no\n"
                "req_extensions = ext\n\n"
                "[dn]\nCN = localhost\n\n"
                "[ext]\nsubjectAltName = @san\n\n"
                "[san]\nDNS.1 = localhost\nIP.1 = 127.0.0.1\n"
            )
            if self.host_for_san not in {"localhost", "127.0.0.1"}:
                if self._is_ipv4(self.host_for_san):
                    tmp.write(f"IP.2 = {self.host_for_san}\n")
                else:
                    tmp.write(f"DNS.2 = {self.host_for_san}\n")

        try:
            self._run([
                "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.server_key),
                "-out", str(self.server_csr),
                "-config", str(cnf),
            ])
            self._run([
                "openssl", "x509", "-req",
                "-in", str(self.server_csr),
                "-CA", str(self.ca_cert), "-CAkey", str(self.ca_key),
                "-CAcreateserial",
                "-out", str(self.server_cert),
                "-days", "7", "-sha256",
                "-extensions", "ext", "-extfile", str(cnf),
            ])

            serial = self._run(
                ["openssl", "x509", "-in", str(self.server_cert), "-noout", "-serial"],
                capture=True,
            ).strip()
            now = dt.datetime.now().isoformat(timespec="seconds")

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(self.server_cert), keyfile=str(self.server_key))

            with self._lock:
                self._context = ctx
                self._serial = serial
                self._generated_at = now
                self._rotation_count += 1
        finally:
            try:
                cnf.unlink(missing_ok=True)
            except Exception:
                pass

    def get_context_and_info(self) -> tuple[ssl.SSLContext, str, str]:
        with self._lock:
            if self._context is None:
                raise RuntimeError("TLS context not ready.")
            return self._context, self._serial, self._generated_at

    @property
    def rotation_count(self) -> int:
        with self._lock:
            return self._rotation_count

    # ── private ─────────────────────────────────────────────────────

    def _generate_ca(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".cnf") as tmp:
            ca_cnf = Path(tmp.name)
            tmp.write(
                "[req]\ndistinguished_name = dn\nprompt = no\n"
                "x509_extensions = v3\n\n[dn]\nCN = Local Dev CA\n\n"
                "[v3]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
                "keyUsage = critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier = hash\n"
                "authorityKeyIdentifier = keyid:always,issuer\n"
            )
        try:
            self._run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.ca_key), "-out", str(self.ca_cert),
                "-sha256", "-days", "3650", "-config", str(ca_cnf),
            ])
        finally:
            try:
                ca_cnf.unlink(missing_ok=True)
            except Exception:
                pass

    @staticmethod
    def _is_ipv4(v: str) -> bool:
        parts = v.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False

    @staticmethod
    def _run(cmd: list[str], capture: bool = False) -> str:
        proc = subprocess.run(
            cmd, check=False,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"openssl failed: {proc.stderr.strip()}")
        return proc.stdout if capture else ""


# ─── server ────────────────────────────────────────────────────────────

def _rotation_loop(mgr: CertManager, every: int, stop: threading.Event) -> None:
    while not stop.wait(every):
        try:
            mgr.rotate()
            _, serial, at = mgr.get_context_and_info()
            _log("ROTATE", f"cert updated {at}  {serial}")
        except Exception as exc:
            _log("ROTATE", f"FAILED: {exc}")


def _handle_client(raw: socket.socket, addr: tuple[str, int], mgr: CertManager) -> None:
    try:
        ctx, serial, at = mgr.get_context_and_info()
        with ctx.wrap_socket(raw, server_side=True) as tls:
            tls.settimeout(30)
            tls.sendall(f"TLS OK | cert {serial} | generated {at}\n".encode())
            while True:
                data = tls.recv(4096)
                if not data:
                    break
                msg = data.decode("utf-8", errors="replace").strip()
                if msg.lower() in {"quit", "exit"}:
                    tls.sendall(b"bye\n")
                    break
                tls.sendall(f"echo: {msg}\n".encode())
    except ssl.SSLError as exc:
        _log("CLIENT", f"{addr} tls error: {exc}")
    except Exception as exc:
        _log("CLIENT", f"{addr} error: {exc}")
    finally:
        try:
            raw.close()
        except Exception:
            pass


def run_server(
    host: str,
    port: int,
    cert_dir: Path,
    rotate_every: int,
    stop_event: Optional[threading.Event] = None,
) -> CertManager:
    """Start the TLS server.  Returns the CertManager (useful for monitor mode)."""
    mgr = CertManager(cert_dir=cert_dir, host_for_san=host)
    mgr.ensure_prerequisites()
    mgr.rotate()
    _, serial, at = mgr.get_context_and_info()
    _log("INIT", f"cert ready {at}  {serial}")
    _log("INIT", f"CA cert for clients: {mgr.ca_cert}")

    stop = stop_event or threading.Event()

    rot = threading.Thread(target=_rotation_loop, args=(mgr, rotate_every, stop), daemon=True)
    rot.start()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(50)
    sock.settimeout(1.0)
    _log("LISTEN", f"{host}:{port}  (rotation every {rotate_every}s)")

    def _accept_loop() -> None:
        try:
            while not stop.is_set():
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=_handle_client, args=(conn, addr, mgr), daemon=True).start()
        finally:
            sock.close()

    if stop_event is not None:
        # Called from monitor mode — run accept in a background thread.
        threading.Thread(target=_accept_loop, daemon=True).start()
    else:
        # Standalone server — block in main thread.
        try:
            _accept_loop()
        except KeyboardInterrupt:
            _log("STOP", "shutting down…")
        finally:
            stop.set()

    return mgr


# ─── client ────────────────────────────────────────────────────────────

def _make_client_ctx(ca_cert: Path, insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        return ssl._create_unverified_context()  # noqa: SLF001
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_cert))
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def probe_once(
    host: str,
    port: int,
    ca_cert: Path,
    message: str = "ping",
    insecure: bool = False,
) -> dict[str, str]:
    """Connect once, send a message, return parsed result dict."""
    ctx = _make_client_ctx(ca_cert, insecure)
    with socket.create_connection((host, port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.settimeout(10)
            banner = tls.recv(4096).decode("utf-8", errors="replace").strip()
            tls.sendall((message + "\n").encode())
            reply = tls.recv(4096).decode("utf-8", errors="replace").strip()
            tls.sendall(b"quit\n")
            try:
                tls.recv(4096)
            except Exception:
                pass

            peer_cert = tls.getpeercert(binary_form=False)
            tls_version = tls.version() or "unknown"
            cipher = tls.cipher()
            cipher_name = cipher[0] if cipher else "unknown"

    return {
        "banner": banner,
        "reply": reply,
        "tls_version": tls_version,
        "cipher": cipher_name,
        "peer_subject": str(peer_cert.get("subject", "")) if peer_cert else "n/a",
        "peer_not_after": str(peer_cert.get("notAfter", "")) if peer_cert else "n/a",
    }


def run_client(
    host: str,
    port: int,
    ca_cert: Path,
    message: str,
    loop: bool,
    interval: int,
    insecure: bool,
) -> None:
    attempt = 0
    while True:
        attempt += 1
        try:
            info = probe_once(host, port, ca_cert, message, insecure)
            _log(f"PROBE {attempt}", info["banner"])
            _log(f"PROBE {attempt}", f"reply: {info['reply']}")
            _log(f"PROBE {attempt}", f"{info['tls_version']} / {info['cipher']}")
        except Exception as exc:
            _log(f"PROBE {attempt}", f"ERROR: {exc}")
        if not loop:
            break
        time.sleep(interval)


# ─── monitor mode ──────────────────────────────────────────────────────

_CLEAR = "\033[2J\033[H"  # ANSI: clear screen + home cursor
_BOLD = "\033[1m"
_GREEN = "\033[32m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_RESET = "\033[0m"


def _monitor_banner(
    host: str,
    port: int,
    rotate_every: int,
    probe_num: int,
    mgr: CertManager,
    probe_result: Optional[dict[str, str]],
    probe_error: Optional[str],
    uptime_start: float,
) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    uptime = int(time.time() - uptime_start)
    mins, secs = divmod(uptime, 60)
    hrs, mins = divmod(mins, 60)

    try:
        _, serial, gen_at = mgr.get_context_and_info()
    except Exception:
        serial, gen_at = "n/a", "n/a"

    status_color = _GREEN if probe_result else _RED
    status_text = "CONNECTED" if probe_result else "FAILED"

    lines = [
        f"{_CLEAR}{_BOLD}{_CYAN}╔══════════════════════════════════════════════════════════════╗{_RESET}",
        f"{_BOLD}{_CYAN}║  SSL ROTATING CERT MONITOR                                  ║{_RESET}",
        f"{_BOLD}{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}",
        f"{_CYAN}║{_RESET}  Time        : {now:<45}{_CYAN}║{_RESET}",
        f"{_CYAN}║{_RESET}  Uptime      : {hrs:02d}:{mins:02d}:{secs:02d}{' ' * 38}{_CYAN}║{_RESET}",
        f"{_CYAN}║{_RESET}  Server      : {host}:{port:<40}{_CYAN}║{_RESET}",
        f"{_CYAN}║{_RESET}  Rotation    : every {rotate_every}s   (count: {mgr.rotation_count}){' ' * max(0, 28 - len(str(rotate_every)) - len(str(mgr.rotation_count)))}{_CYAN}║{_RESET}",
        f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}",
        f"{_CYAN}║{_RESET}  {_BOLD}Current Certificate{_RESET}{' ' * 41}{_CYAN}║{_RESET}",
        f"{_CYAN}║{_RESET}    Serial    : {serial:<45}{_CYAN}║{_RESET}",
        f"{_CYAN}║{_RESET}    Generated : {gen_at:<45}{_CYAN}║{_RESET}",
        f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}",
        f"{_CYAN}║{_RESET}  {_BOLD}Probe #{probe_num}{_RESET}  [{status_color}{status_text}{_RESET}]{' ' * max(0, 38 - len(str(probe_num)) - len(status_text))}{_CYAN}║{_RESET}",
    ]

    if probe_result:
        lines += [
            f"{_CYAN}║{_RESET}    TLS       : {probe_result['tls_version']:<45}{_CYAN}║{_RESET}",
            f"{_CYAN}║{_RESET}    Cipher    : {probe_result['cipher']:<45}{_CYAN}║{_RESET}",
            f"{_CYAN}║{_RESET}    Banner    : {probe_result['banner'][:45]:<45}{_CYAN}║{_RESET}",
            f"{_CYAN}║{_RESET}    Reply     : {probe_result['reply'][:45]:<45}{_CYAN}║{_RESET}",
            f"{_CYAN}║{_RESET}    Expires   : {probe_result['peer_not_after'][:45]:<45}{_CYAN}║{_RESET}",
        ]
    elif probe_error:
        lines += [
            f"{_CYAN}║{_RESET}    {_RED}Error: {probe_error[:53]:<53}{_RESET}{_CYAN}║{_RESET}",
        ]

    lines += [
        f"{_CYAN}╠══════════════════════════════════════════════════════════════╣{_RESET}",
        f"{_CYAN}║{_RESET}  {_YELLOW}Press Ctrl+C to stop{_RESET}{' ' * 40}{_CYAN}║{_RESET}",
        f"{_BOLD}{_CYAN}╚══════════════════════════════════════════════════════════════╝{_RESET}",
    ]
    return "\n".join(lines)


def run_monitor(
    host: str,
    port: int,
    cert_dir: Path,
    rotate_every: int,
    probe_interval: int,
) -> None:
    stop = threading.Event()
    _log("MONITOR", "starting server…")
    mgr = run_server(host, port, cert_dir, rotate_every, stop_event=stop)

    ca_cert = mgr.ca_cert
    uptime_start = time.time()
    probe_num = 0

    # Give the server a moment to bind.
    time.sleep(0.5)

    try:
        while True:
            probe_num += 1
            result: Optional[dict[str, str]] = None
            error: Optional[str] = None
            try:
                result = probe_once(host, port, ca_cert, message="monitor-ping")
            except Exception as exc:
                error = str(exc)

            banner = _monitor_banner(
                host, port, rotate_every, probe_num,
                mgr, result, error, uptime_start,
            )
            print(banner, flush=True)
            time.sleep(probe_interval)
    except KeyboardInterrupt:
        print(f"\n{_YELLOW}[MONITOR] shutting down…{_RESET}", flush=True)
    finally:
        stop.set()


# ─── all-in-one mode ───────────────────────────────────────────────────

def _client_loop_thread(
    host: str,
    port: int,
    ca_cert: Path,
    interval: int,
    stop: threading.Event,
) -> None:
    """Background thread that runs the client in a loop, logging to console."""
    attempt = 0
    while not stop.is_set():
        attempt += 1
        try:
            info = probe_once(host, port, ca_cert, message="hello")
            _log(f"CLIENT {attempt}", info["banner"])
            _log(f"CLIENT {attempt}", f"reply: {info['reply']}")
        except Exception as exc:
            _log(f"CLIENT {attempt}", f"ERROR: {exc}")
        stop.wait(interval)


def run_all(
    host: str,
    port: int,
    cert_dir: Path,
    rotate_every: int,
    probe_interval: int,
    client_interval: int,
) -> None:
    """Launch server + client + monitor dashboard in a single process."""
    stop = threading.Event()

    # 1. Start the server (background threads)
    _log("ALL", "starting server…")
    mgr = run_server(host, port, cert_dir, rotate_every, stop_event=stop)
    ca_cert = mgr.ca_cert
    time.sleep(0.5)

    # 2. Start the client loop in a background thread
    _log("ALL", "starting client loop…")
    client_thread = threading.Thread(
        target=_client_loop_thread,
        args=(host, port, ca_cert, client_interval, stop),
        daemon=True,
    )
    client_thread.start()

    # 3. Run the monitor dashboard in the foreground
    _log("ALL", "starting monitor dashboard…")
    uptime_start = time.time()
    probe_num = 0

    try:
        while True:
            probe_num += 1
            result: Optional[dict[str, str]] = None
            error: Optional[str] = None
            try:
                result = probe_once(host, port, ca_cert, message="monitor-ping")
            except Exception as exc:
                error = str(exc)

            banner = _monitor_banner(
                host, port, rotate_every, probe_num,
                mgr, result, error, uptime_start,
            )
            print(banner, flush=True)
            time.sleep(probe_interval)
    except KeyboardInterrupt:
        print(f"\n{_YELLOW}[ALL] shutting down server + client + monitor…{_RESET}", flush=True)
    finally:
        stop.set()
        client_thread.join(timeout=3)


# ─── CLI ───────────────────────────────────────────────────────────────

def _log(tag: str, msg: str) -> None:
    ts = dt.datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{tag}] {msg}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TLS rotating-cert server + client + live monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            examples:
              %(prog)s server  --port 9443 --rotate-seconds 120
              %(prog)s client  --port 9443 --ca-cert ssl_material/ca_cert.pem --loop
              %(prog)s monitor --port 9443 --rotate-seconds 60 --probe-interval 10
        """),
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    # --- server ---
    srv = sub.add_parser("server", help="Run the TLS server")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8443)
    srv.add_argument("--cert-dir", default="ssl_material")
    srv.add_argument("--rotate-seconds", type=int, default=300)

    # --- client ---
    cli = sub.add_parser("client", help="Run the TLS client")
    cli.add_argument("--host", default="127.0.0.1")
    cli.add_argument("--port", type=int, default=8443)
    cli.add_argument("--ca-cert", default="ssl_material/ca_cert.pem")
    cli.add_argument("--message", default="hello")
    cli.add_argument("--loop", action="store_true")
    cli.add_argument("--interval", type=int, default=60)
    cli.add_argument("--insecure", action="store_true")

    # --- monitor ---
    mon = sub.add_parser("monitor", help="Server + live client probe dashboard")
    mon.add_argument("--host", default="127.0.0.1")
    mon.add_argument("--port", type=int, default=8443)
    mon.add_argument("--cert-dir", default="ssl_material")
    mon.add_argument("--rotate-seconds", type=int, default=120)
    mon.add_argument("--probe-interval", type=int, default=10,
                     help="Seconds between client probes (default: 10)")

    # --- all (server + client + monitor) ---
    all_cmd = sub.add_parser("all", help="Launch server + client + monitor in one command")
    all_cmd.add_argument("--host", default="127.0.0.1")
    all_cmd.add_argument("--port", type=int, default=8443)
    all_cmd.add_argument("--cert-dir", default="ssl_material")
    all_cmd.add_argument("--rotate-seconds", type=int, default=120)
    all_cmd.add_argument("--probe-interval", type=int, default=10,
                         help="Seconds between monitor probes (default: 10)")
    all_cmd.add_argument("--client-interval", type=int, default=30,
                         help="Seconds between client reconnects (default: 30)")

    return parser


def main() -> None:
    args = build_parser().parse_args()

    if args.mode == "server":
        run_server(args.host, args.port, Path(args.cert_dir), args.rotate_seconds)

    elif args.mode == "client":
        ca = Path(args.ca_cert)
        if not args.insecure and not ca.exists():
            sys.exit(f"CA cert not found: {ca}")
        run_client(args.host, args.port, ca, args.message,
                   args.loop, args.interval, args.insecure)

    elif args.mode == "monitor":
        run_monitor(args.host, args.port, Path(args.cert_dir),
                    args.rotate_seconds, args.probe_interval)

    elif args.mode == "all":
        run_all(args.host, args.port, Path(args.cert_dir),
                args.rotate_seconds, args.probe_interval,
                args.client_interval)


if __name__ == "__main__":
    main()
