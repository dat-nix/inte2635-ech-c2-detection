#!/usr/bin/env python3
"""Isolated TLS 1.3 C2 Server listening on 6 dedicated ports for 6 jitter scenarios."""

from __future__ import annotations

import os
import random
import socket
import ssl
import struct
import subprocess
import threading

PORTS = [14431, 14432, 14433, 14434, 14435, 14436]
CERT_PATH = "/tmp/c2_server.crt"
KEY_PATH = "/tmp/c2_server.key"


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
            "1",
            "-nodes",
            "-subj",
            "/CN=c2-lab.local",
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


def handle_client(raw_sock: socket.socket, ctx: ssl.SSLContext, port: int) -> None:
    rng = random.Random(port + 1000)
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
                # Reply with randomized 120-260 byte encrypted beacon response
                resp_len = rng.randint(120, 260)
                resp = os.urandom(resp_len)
                tls_conn.sendall(struct.pack("!H", resp_len) + resp)
    except Exception as exc:
        print(f"[server:{port}] closed: {exc}", flush=True)


def serve_port(port: int, ctx: ssl.SSLContext) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(4)
    print(f"[server:{port}] listening (TLSv1.3)", flush=True)
    while True:
        client_sock, _ = srv.accept()
        threading.Thread(target=handle_client, args=(client_sock, ctx, port), daemon=True).start()


def main() -> None:
    ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)

    threads = []
    for p in PORTS:
        t = threading.Thread(target=serve_port, args=(p, ctx), daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
