#!/usr/bin/env python3
"""
Isolated 60-minute Lab Server:
  1. 6 TLS 1.3-only persistent C2 tunnel listeners (ports 14431..14436)
  2. Local HTTP backend (127.0.0.1:18080) behind nginx TLS 1.3 / HTTP/2 reverse proxy
     serving realistic variable-size JSON (api-agent) and DoH/telemetry responses.
"""

from __future__ import annotations

import http.server
import json
import os
import random
import socket
import socketserver
import ssl
import struct
import subprocess
import threading

C2_PORTS = [14431, 14432, 14433, 14434, 14435, 14436]
CERT_PATH = "/tmp/c2_server_60m.crt"
KEY_PATH = "/tmp/c2_server_60m.key"
BENIGN_BACKEND_PORT = 18080


def ensure_cert() -> None:
    if os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH):
        return
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            KEY_PATH,
            "-out",
            CERT_PATH,
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=lab-60m.local",
            "-addext",
            "subjectAltName=DNS:api-agent.lab.local,DNS:doh-telemetry.lab.local,DNS:c2-server-60m",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def recv_exact(conn: ssl.SSLSocket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def handle_c2_client(raw_sock: socket.socket, ctx: ssl.SSLContext, port: int) -> None:
    rng = random.Random(port + 6000)
    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        with ctx.wrap_socket(raw_sock, server_side=True) as tls_conn:
            while True:
                hdr = recv_exact(tls_conn, 2)
                if hdr is None:
                    break
                (length,) = struct.unpack("!H", hdr)
                payload = recv_exact(tls_conn, length)
                if payload is None:
                    break
                resp_len = rng.randint(120, 260)
                tls_conn.sendall(struct.pack("!H", resp_len) + os.urandom(resp_len))
    except Exception as exc:
        print(f"[c2-server-60m:{port}] closed: {exc}", flush=True)


def serve_c2_port(port: int, ctx: ssl.SSLContext) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(8)
    print(f"[c2-server-60m:{port}] listening (TLSv1.3)", flush=True)
    while True:
        client_sock, _ = srv.accept()
        threading.Thread(target=handle_c2_client, args=(client_sock, ctx, port), daemon=True).start()


class BenignBackendHandler(http.server.BaseHTTPRequestHandler):
    rng = random.Random(8844)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_payload(self, ctype: str, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/api/"):
            pad_len = self.rng.randint(350, 2400)
            body = json.dumps(
                {
                    "status": "ok",
                    "endpoint": self.path,
                    "tasks": self.rng.randint(0, 4),
                    "payload": "x" * pad_len,
                }
            ).encode("utf-8")
            self._send_payload("application/json", body)
        else:
            # Simulated DNS-over-HTTPS / telemetry reply (180-900 bytes)
            body = os.urandom(self.rng.randint(180, 900))
            self._send_payload("application/dns-message", body)

    def do_POST(self) -> None:
        clen = int(self.headers.get("Content-Length", "0"))
        if clen > 0:
            _ = self.rfile.read(clen)
        if self.path.startswith("/api/"):
            pad_len = self.rng.randint(500, 3200)
            body = json.dumps({"status": "accepted", "result": "y" * pad_len}).encode("utf-8")
            self._send_payload("application/json", body)
        else:
            body = os.urandom(self.rng.randint(160, 750))
            self._send_payload("application/dns-message", body)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_benign_backend() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", BENIGN_BACKEND_PORT), BenignBackendHandler)
    print(f"[benign-backend:127.0.0.1:{BENIGN_BACKEND_PORT}] listening", flush=True)
    httpd.serve_forever()


def main() -> None:
    ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)

    threads = [threading.Thread(target=serve_benign_backend, daemon=True)]
    threads[0].start()

    for p in C2_PORTS:
        t = threading.Thread(target=serve_c2_port, args=(p, ctx), daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
