#!/usr/bin/env python3
"""Isolated TLS 1.3 C2 Implant generating 6 parallel jitter/evasion beacon profiles."""

from __future__ import annotations

import math
import os
import random
import socket
import ssl
import struct
import threading
import time

SERVER_HOST = os.environ.get("C2_SERVER_HOST", "c2-server")
BASE_INTERVAL = 2.5
DURATION_SEC = 300.0

SCENARIOS = [
    ("jitter_00", 14431, "uniform", 0.00, 101),
    ("jitter_20", 14432, "uniform", 0.20, 102),
    ("jitter_40", 14433, "uniform", 0.40, 103),
    ("jitter_60", 14434, "uniform", 0.60, 104),
    ("jitter_80", 14435, "uniform", 0.80, 105),
    ("lognormal_nonstationary", 14436, "lognormal", 1.15, 106),
]


def recv_exact(conn: ssl.SSLSocket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def next_sleep(mode: str, param: float, rng: random.Random, progress: float) -> float:
    if mode == "uniform":
        if param <= 0.0:
            return BASE_INTERVAL
        lo = BASE_INTERVAL * (1.0 - param)
        hi = BASE_INTERVAL * (1.0 + param)
        return rng.uniform(lo, hi)
    # Non-stationary heavy-tailed lognormal (drifting median + high sigma)
    drift_median = 1.2 + 4.3 * progress
    mu = math.log(drift_median)
    val = rng.lognormvariate(mu, param)
    return max(0.60, min(val, 22.0))


def run_scenario(name: str, port: int, mode: str, param: float, seed: int) -> None:
    rng = random.Random(seed)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    t_start = time.monotonic()
    t_end = t_start + DURATION_SEC
    bursts = 0

    raw = socket.create_connection((SERVER_HOST, port), timeout=15)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with ctx.wrap_socket(raw, server_hostname=None) as tls_conn:
        print(f"[implant:{name}] connected {tls_conn.version()} cipher={tls_conn.cipher()[0]}", flush=True)
        while True:
            now = time.monotonic()
            if now >= t_end:
                break
            req_len = rng.randint(180, 350)
            tls_conn.sendall(struct.pack("!H", req_len) + os.urandom(req_len))
            hdr = recv_exact(tls_conn, 2)
            if hdr is None:
                break
            (rlen,) = struct.unpack("!H", hdr)
            if recv_exact(tls_conn, rlen) is None:
                break
            bursts += 1

            progress = min(1.0, max(0.0, (time.monotonic() - t_start) / DURATION_SEC))
            slp = next_sleep(mode, param, rng, progress)
            rem = t_end - time.monotonic()
            if rem <= 0.2:
                break
            time.sleep(min(slp, rem))

    elapsed = time.monotonic() - t_start
    print(f"[implant:{name}] done: bursts={bursts}, elapsed={elapsed:.2f}s", flush=True)


def main() -> None:
    threads = []
    for args in SCENARIOS:
        t = threading.Thread(target=run_scenario, args=args)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    print("[implant] all 6 scenarios completed.", flush=True)


if __name__ == "__main__":
    main()
