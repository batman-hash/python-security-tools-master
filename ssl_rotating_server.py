#!/usr/bin/env python3
"""TLS socket server with automatic certificate/key rotation.

- Generates a local CA certificate if one does not exist.
- Generates a server key/certificate signed by the local CA.
- Rotates the server key/certificate on a fixed interval (default 300s).
- New incoming TLS connections use the latest certificate.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional


class CertManager:
    def __init__(self, cert_dir: Path, host_for_san: str = "localhost") -> None:
        self.cert_dir = cert_dir
        self.host_for_san = host_for_san
        self.ca_key = self.cert_dir / "ca_key.pem"
        self.ca_cert = self.cert_dir / "ca_cert.pem"
        self.server_key = self.cert_dir / "server_key.pem"
        self.server_csr = self.cert_dir / "server.csr"
        self.server_cert = self.cert_dir / "server_cert.pem"

        self._lock = threading.Lock()
        self._context: Optional[ssl.SSLContext] = None
        self._serial_info = "unknown"
        self._generated_at = "never"

    def ensure_prerequisites(self) -> None:
        if shutil.which("openssl") is None:
            raise RuntimeError("openssl command not found. Install OpenSSL first.")
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        if not self.ca_key.exists() or not self.ca_cert.exists():
            with tempfile.NamedTemporaryFile("w", delete=False, suffix=".cnf") as tmp:
                ca_cnf = Path(tmp.name)
                tmp.write(
                    "[req]\n"
                    "distinguished_name = dn\n"
                    "prompt = no\n"
                    "x509_extensions = v3_ca\n\n"
                    "[dn]\n"
                    "CN = Local Dev CA\n\n"
                    "[v3_ca]\n"
                    "basicConstraints = critical,CA:TRUE,pathlen:0\n"
                    "keyUsage = critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier = hash\n"
                    "authorityKeyIdentifier = keyid:always,issuer\n"
                )

            self._run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(self.ca_key),
                    "-out",
                    str(self.ca_cert),
                    "-sha256",
                    "-days",
                    "3650",
                    "-config",
                    str(ca_cnf),
                ]
            )
            try:
                ca_cnf.unlink(missing_ok=True)
            except Exception:
                pass

    def rotate(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".cnf") as tmp:
            cnf_path = Path(tmp.name)
            tmp.write(
                "[req]\n"
                "distinguished_name = req_distinguished_name\n"
                "prompt = no\n"
                "req_extensions = req_ext\n\n"
                "[req_distinguished_name]\n"
                "CN = localhost\n\n"
                "[req_ext]\n"
                "subjectAltName = @alt_names\n\n"
                "[alt_names]\n"
                "DNS.1 = localhost\n"
                "IP.1 = 127.0.0.1\n"
            )
            if self.host_for_san not in {"localhost", "127.0.0.1"}:
                if self._is_ipv4(self.host_for_san):
                    tmp.write(f"IP.2 = {self.host_for_san}\n")
                else:
                    tmp.write(f"DNS.2 = {self.host_for_san}\n")

        try:
            self._run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(self.server_key),
                    "-out",
                    str(self.server_csr),
                    "-config",
                    str(cnf_path),
                ]
            )

            self._run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-in",
                    str(self.server_csr),
                    "-CA",
                    str(self.ca_cert),
                    "-CAkey",
                    str(self.ca_key),
                    "-CAcreateserial",
                    "-out",
                    str(self.server_cert),
                    "-days",
                    "7",
                    "-sha256",
                    "-extensions",
                    "req_ext",
                    "-extfile",
                    str(cnf_path),
                ]
            )

            serial = self._run(
                ["openssl", "x509", "-in", str(self.server_cert), "-noout", "-serial"],
                capture=True,
            ).strip()
            generated_at = dt.datetime.now().isoformat(timespec="seconds")

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(self.server_cert), keyfile=str(self.server_key))

            with self._lock:
                self._context = ctx
                self._serial_info = serial
                self._generated_at = generated_at
        finally:
            try:
                cnf_path.unlink(missing_ok=True)
            except Exception:
                pass

    def get_context_and_info(self) -> tuple[ssl.SSLContext, str, str]:
        with self._lock:
            if self._context is None:
                raise RuntimeError("TLS context not initialized yet.")
            return self._context, self._serial_info, self._generated_at

    @staticmethod
    def _is_ipv4(value: str) -> bool:
        parts = value.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False

    @staticmethod
    def _run(cmd: list[str], capture: bool = False) -> str:
        proc = subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
        return proc.stdout if capture else ""


def rotation_loop(manager: CertManager, every_seconds: int, stop_event: threading.Event) -> None:
    while not stop_event.wait(every_seconds):
        try:
            manager.rotate()
            _, serial, generated_at = manager.get_context_and_info()
            print(f"[ROTATE] cert updated at {generated_at} ({serial})", flush=True)
        except Exception as exc:
            print(f"[ROTATE] failed: {exc}", flush=True)


def handle_client(raw_conn: socket.socket, addr: tuple[str, int], manager: CertManager) -> None:
    try:
        context, serial, generated_at = manager.get_context_and_info()
        with context.wrap_socket(raw_conn, server_side=True) as tls_conn:
            tls_conn.settimeout(30)
            banner = f"TLS OK | cert {serial} | generated {generated_at}\n"
            tls_conn.sendall(banner.encode("utf-8"))
            while True:
                data = tls_conn.recv(4096)
                if not data:
                    break
                msg = data.decode("utf-8", errors="replace").strip()
                if msg.lower() in {"quit", "exit"}:
                    tls_conn.sendall(b"bye\n")
                    break
                reply = f"echo: {msg}\n"
                tls_conn.sendall(reply.encode("utf-8"))
    except ssl.SSLError as exc:
        print(f"[CLIENT {addr}] tls error: {exc}", flush=True)
    except Exception as exc:
        print(f"[CLIENT {addr}] error: {exc}", flush=True)
    finally:
        try:
            raw_conn.close()
        except Exception:
            pass


def run_server(host: str, port: int, cert_dir: Path, rotate_every: int) -> None:
    manager = CertManager(cert_dir=cert_dir, host_for_san=host)
    manager.ensure_prerequisites()
    manager.rotate()
    _, serial, generated_at = manager.get_context_and_info()
    print(f"[INIT] cert ready at {generated_at} ({serial})", flush=True)
    print(f"[INIT] CA cert for clients: {manager.ca_cert}", flush=True)

    stop_event = threading.Event()
    rot_thread = threading.Thread(
        target=rotation_loop,
        args=(manager, rotate_every, stop_event),
        daemon=True,
    )
    rot_thread.start()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(50)
    sock.settimeout(1.0)

    print(f"[LISTEN] {host}:{port} (rotation every {rotate_every}s)", flush=True)

    try:
        while True:
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            t = threading.Thread(target=handle_client, args=(conn, addr, manager), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[STOP] shutting down...", flush=True)
    finally:
        stop_event.set()
        sock.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SSL socket server with automatic cert rotation")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="Bind port (default: 8443)")
    parser.add_argument(
        "--cert-dir",
        default="ssl_material",
        help="Directory for generated CA/server certs (default: ssl_material)",
    )
    parser.add_argument(
        "--rotate-seconds",
        type=int,
        default=300,
        help="Rotate server key/cert every N seconds (default: 300)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    run_server(args.host, args.port, Path(args.cert_dir), args.rotate_seconds)


if __name__ == "__main__":
    main()
