#!/usr/bin/env python3
"""
Isolated 60-minute Hard Negative Benign TLS 1.3 Client (uses libcurl / HTTP/2 stack,
distinct from Python ssl used by C2 implants).

Generates 2 concurrent realistic benign TLS 1.3/HTTP2 flows over 3600s:
  1. benign_api_agent (port 18443, SNI api-agent.lab.local):
     AI-Agent / REST polling every ~20-40s with natural jitter + occasional 2-3 rapid
     tool-call bursts (>= 90 bursts in 60 min, well above Gated >= 10 threshold).
  2. benign_doh_telemetry (port 18444, SNI doh-telemetry.lab.local):
     Irregular exponential/bursty DoH & telemetry queries averaging ~45-55s
     (>= 55 bursts in 60 min, well above Gated >= 10 threshold).
"""

from __future__ import annotations

import os
import random
import socket
import subprocess
import threading
import time

SERVER_HOST = os.environ.get("C2_SERVER_HOST", "c2-server-60m")
DURATION_SEC = 3600.0


def resolve_server_ip() -> str:
    return socket.gethostbyname(SERVER_HOST)


def curl_http2_request(
    server_ip: str,
    sni_host: str,
    port: int,
    paths: list[str],
    post_payload: bytes | None = None,
) -> bool:
    cmd = [
        "curl",
        "-sS",
        "-k",
        "--tlsv1.3",
        "--tls-max",
        "1.3",
        "--http2",
        "--max-time",
        "10",
        "--resolve",
        f"{sni_host}:{port}:{server_ip}",
        "-o",
        "/dev/null",
    ]
    if post_payload is not None:
        cmd.extend(["-X", "POST", "-H", "Content-Type: application/octet-stream", "--data-binary", "@-"])
    for p in paths:
        cmd.append(f"https://{sni_host}:{port}{p}")

    proc = subprocess.run(
        cmd,
        input=post_payload,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return proc.returncode == 0


def run_benign_api_agent(server_ip: str) -> None:
    rng = random.Random(7001)
    t_start = time.monotonic()
    t_end = t_start + DURATION_SEC
    cycles = 0
    reqs = 0
    print(f"[benign-60m:api_agent] started -> api-agent.lab.local:18443 ({server_ip})", flush=True)

    while True:
        if time.monotonic() >= t_end:
            break
        # 25% chance of a 2-3 request tool-call burst over the same HTTP/2 session; else 1 poll
        if rng.random() < 0.25:
            n_calls = rng.choice([2, 3])
            paths = [f"/api/v1/tool_call?step={i}&id={cycles}" for i in range(n_calls)]
            ok = curl_http2_request(server_ip, "api-agent.lab.local", 18443, paths)
            reqs += n_calls if ok else 0
        else:
            payload = os.urandom(rng.randint(120, 600))
            ok = curl_http2_request(server_ip, "api-agent.lab.local", 18443, [f"/api/v1/poll?c={cycles}"], post_payload=payload)
            reqs += 1 if ok else 0
        cycles += 1

        # Natural polling interval ~20-40s (mean ~30s -> ~115-120 bursts/hour)
        slp = rng.uniform(20.0, 40.0)
        rem = t_end - time.monotonic()
        if rem <= 1.0:
            break
        time.sleep(min(slp, rem))

    print(f"[benign-60m:api_agent] done: cycles={cycles}, reqs={reqs}, elapsed={time.monotonic()-t_start:.1f}s", flush=True)


def run_benign_doh_telemetry(server_ip: str) -> None:
    rng = random.Random(7002)
    t_start = time.monotonic()
    t_end = t_start + DURATION_SEC
    cycles = 0
    reqs = 0
    print(f"[benign-60m:doh_telemetry] started -> doh-telemetry.lab.local:18444 ({server_ip})", flush=True)

    while True:
        if time.monotonic() >= t_end:
            break
        # Bursty DoH lookup (occasionally 2 rapid queries in one HTTP/2 session) or telemetry POST
        if rng.random() < 0.35:
            paths = [f"/dns-query?q={cycles}_a", f"/dns-query?q={cycles}_b"]
            ok = curl_http2_request(server_ip, "doh-telemetry.lab.local", 18444, paths)
            reqs += 2 if ok else 0
        else:
            payload = os.urandom(rng.randint(80, 480))
            ok = curl_http2_request(server_ip, "doh-telemetry.lab.local", 18444, [f"/telemetry/v2?c={cycles}"], post_payload=payload)
            reqs += 1 if ok else 0
        cycles += 1

        # Exponential irregular gap (mean 48s, clipped [4s, 140s] -> ~70 bursts/hour)
        slp = max(4.0, min(rng.expovariate(1.0 / 48.0), 140.0))
        rem = t_end - time.monotonic()
        if rem <= 1.0:
            break
        time.sleep(min(slp, rem))

    print(f"[benign-60m:doh_telemetry] done: cycles={cycles}, reqs={reqs}, elapsed={time.monotonic()-t_start:.1f}s", flush=True)


def main() -> None:
    server_ip = resolve_server_ip()
    t1 = threading.Thread(target=run_benign_api_agent, args=(server_ip,))
    t2 = threading.Thread(target=run_benign_doh_telemetry, args=(server_ip,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    print("[benign-60m] both Hard Negative streams completed.", flush=True)


if __name__ == "__main__":
    main()
