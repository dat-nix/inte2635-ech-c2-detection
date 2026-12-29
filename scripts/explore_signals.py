#!/usr/bin/env python3
"""Step 4A: Intra-flow Burst Timing (1h PCAPNG) & JA4+/Behavioral Comparison (24h Zeek JSON)."""

from __future__ import annotations

import json
import socket
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import dpkt
import numpy as np
import pandas as pd

BASE_DIR = Path("/home/datnix/inte2635-c2")
PCAP_1H = BASE_DIR / "pcaps" / "tunneled_c2_beaconing_1hr.pcapng"
LOGS_1H_JSON = BASE_DIR / "logs_sliver_json"
LOGS_24H_JSON = BASE_DIR / "logs_sliver_24h_json"

LOCAL_IP = "192.168.100.129"
C2_IP = "143.198.3.13"
C2_PORT = 11601
BURST_GAP_SEC = 0.5
FFT_DT_SEC = 0.25

RITA_TARGETS = [
    ("143.198.3.13", "C2 (Ligolo-ng/Sliver)"),
    ("185.125.190.58", "RITA FP #1 (Ubuntu NTP)"),
    ("contile.services.mozilla.com", "RITA FP #2"),
    ("connectivity-check.ubuntu.com", "RITA FP #3"),
    ("getpocket.cdn.mozilla.net", "RITA FP #4"),
    ("safebrowsing.googleapis.com", "RITA FP #5"),
    ("spocs.getpocket.com", "RITA FP #6"),
    ("push.services.mozilla.com", "RITA FP #7"),
]


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def group_bursts(timestamps: list[float], gap_sec: float = BURST_GAP_SEC) -> tuple[list[tuple[float, float, int]], np.ndarray]:
    ts = sorted(timestamps)
    if not ts:
        return [], np.array([], dtype=float)
    bursts: list[list[Any]] = [[ts[0], ts[0], 1]]
    for t in ts[1:]:
        if t - bursts[-1][1] <= gap_sec:
            bursts[-1][1] = t
            bursts[-1][2] += 1
        else:
            bursts.append([t, t, 1])
    burst_tuples = [(b[0], b[1], b[2]) for b in bursts]
    starts = np.array([b[0] for b in burst_tuples], dtype=float)
    ibis = np.diff(starts) if len(starts) > 1 else np.array([], dtype=float)
    return burst_tuples, ibis


def top_fft_periods(timestamps: list[float], dt: float = FFT_DT_SEC, top_k: int = 3) -> list[tuple[float, float]]:
    ts = np.sort(np.asarray(timestamps, dtype=float))
    if len(ts) < 4:
        return []
    span = float(ts[-1] - ts[0])
    if span < 2 * dt:
        return []

    n_bins = int(np.ceil(span / dt)) + 1
    idx = np.clip(((ts - ts[0]) / dt).astype(int), 0, n_bins - 1)
    series = np.bincount(idx, minlength=n_bins).astype(float)
    series -= np.mean(series)

    spec = np.abs(np.fft.rfft(series))
    freqs = np.fft.rfftfreq(len(series), d=dt)

    # Ignore DC (0 Hz) and ultra-low frequencies whose period exceeds span / 2
    valid = np.where((freqs > 0) & ((1.0 / np.where(freqs > 0, freqs, np.inf)) <= span / 2.0))[0]
    if len(valid) == 0:
        return []

    # Prefer local spectral maxima; fall back to top raw valid bins if fewer than top_k peaks
    peaks: list[int] = []
    for i in valid:
        if 0 < i < len(spec) - 1 and spec[i] >= spec[i - 1] and spec[i] > spec[i + 1]:
            peaks.append(int(i))
    candidates = peaks if len(peaks) >= top_k else [int(i) for i in valid]
    candidates.sort(key=lambda i: spec[i], reverse=True)

    return [(float(1.0 / freqs[i]), float(spec[i])) for i in candidates[:top_k]]


def analyze_flow(label: str, timestamps: list[float]) -> dict[str, Any]:
    bursts, ibis = group_bursts(timestamps, BURST_GAP_SEC)
    span = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    if len(ibis) > 0:
        mean_ibi = float(np.mean(ibis))
        med_ibi = float(np.median(ibis))
        std_ibi = float(np.std(ibis, ddof=1)) if len(ibis) > 1 else 0.0
        cv_ibi = (std_ibi / mean_ibi) if mean_ibi > 0 else float("nan")
        q1, q3 = np.percentile(ibis, [25, 75])
        q1_q3 = f"{q1:.2f} - {q3:.2f}"
    else:
        mean_ibi = med_ibi = std_ibi = cv_ibi = float("nan")
        q1_q3 = "N/A"

    fft_top = top_fft_periods(timestamps, FFT_DT_SEC, top_k=3)
    fft_str = ", ".join(f"{p:.2f}s (amp={a:.1f})" for p, a in fft_top) if fft_top else "N/A"

    return {
        "Flow": label,
        "Payload Pkts": len(timestamps),
        "Span (s)": round(span, 2),
        "Bursts": len(bursts),
        "IBI Mean (s)": round(mean_ibi, 3) if not np.isnan(mean_ibi) else np.nan,
        "IBI Median (s)": round(med_ibi, 3) if not np.isnan(med_ibi) else np.nan,
        "IBI Std (s)": round(std_ibi, 3) if not np.isnan(std_ibi) else np.nan,
        "IBI CV": round(cv_ibi, 3) if not np.isnan(cv_ibi) else np.nan,
        "IBI Q1-Q3 (s)": q1_q3,
        "Top 3 FFT Periods": fft_str,
    }


def run_analysis_a() -> pd.DataFrame:
    # Map remote IP -> SNI from 1h Zeek ssl.log for readable labels
    s1 = load_jsonl(LOGS_1H_JSON / "ssl.log")
    ip_to_sni: dict[str, Counter[str]] = defaultdict(Counter)
    for row in s1:
        sni = row.get("server_name")
        if sni:
            ip_to_sni[row["id.resp_h"]][sni] += 1

    flow_ts: dict[tuple[str, int, str, int], list[float]] = defaultdict(list)
    ip_ts: dict[tuple[str, int], list[float]] = defaultdict(list)

    with PCAP_1H.open("rb") as fh:
        reader = dpkt.pcapng.Reader(fh)
        for ts, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except Exception:
                continue
            if not isinstance(eth.data, dpkt.ip.IP):
                continue
            ip = eth.data
            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            if len(tcp.data) == 0:
                continue

            src = socket.inet_ntoa(ip.src)
            dst = socket.inet_ntoa(ip.dst)
            if src == LOCAL_IP:
                key = (src, tcp.sport, dst, tcp.dport)
                rem_key = (dst, tcp.dport)
            elif dst == LOCAL_IP:
                key = (dst, tcp.dport, src, tcp.sport)
                rem_key = (src, tcp.sport)
            else:
                continue

            flow_ts[key].append(float(ts))
            ip_ts[rem_key].append(float(ts))

    # C2 flow: 192.168.100.129 <-> 143.198.3.13:11601
    c2_keys = [k for k in flow_ts if k[2] == C2_IP and k[3] == C2_PORT]
    c2_ts = [t for k in c2_keys for t in flow_ts[k]]

    # Find longest single benign TCP flows (distinct destination hosts with >= 3 bursts for meaningful stats)
    benign_single = [
        (k, v, max(v) - min(v))
        for k, v in flow_ts.items()
        if not (k[2] == C2_IP and k[3] == C2_PORT) and len(v) >= 2
    ]
    benign_single.sort(key=lambda item: item[2], reverse=True)

    selected_benign: list[tuple[tuple[str, int, str, int], list[float]]] = []
    seen_dest_ips: set[str] = set()
    for k, v, _ in benign_single:
        b, _ = group_bursts(v, BURST_GAP_SEC)
        if k[2] in seen_dest_ips or len(b) < 3:
            continue
        selected_benign.append((k, v))
        seen_dest_ips.add(k[2])
        if len(selected_benign) == 2:
            break

    rows = [analyze_flow(f"C2 {C2_IP}:{C2_PORT} (single flow)", c2_ts)]
    for idx, (k, v) in enumerate(selected_benign, start=1):
        rem_ip, rem_port = k[2], k[3]
        sni = ip_to_sni[rem_ip].most_common(1)[0][0] if ip_to_sni[rem_ip] else rem_ip
        rows.append(analyze_flow(f"Benign #{idx}: {sni} ({rem_ip}:{rem_port}, sport={k[1]})", v))

    # Also include CIRA DoH (149.112.121.10:443) aggregated across 1h as reference if not already selected
    cira_key = ("149.112.121.10", 443)
    if cira_key in ip_ts and "149.112.121.10" not in seen_dest_ips:
        rows.append(analyze_flow("Benign Ref [agg]: private.canadianshield.cira.ca (149.112.121.10:443)", ip_ts[cira_key]))

    return pd.DataFrame(rows)


def top_non_empty(series: pd.Series) -> str:
    vals = [str(v) for v in series.dropna() if str(v).strip() != ""]
    if not vals:
        return "-"
    val, cnt = Counter(vals).most_common(1)[0]
    total = len(vals)
    return val if cnt == total else f"{val} ({cnt}/{total})"


def run_analysis_b() -> pd.DataFrame:
    conn_rows = load_jsonl(LOGS_24H_JSON / "conn.log")
    ssl_rows = load_jsonl(LOGS_24H_JSON / "ssl.log")
    http_rows = load_jsonl(LOGS_24H_JSON / "http.log")

    conn_df = pd.DataFrame(conn_rows)
    ssl_df = pd.DataFrame(ssl_rows)
    http_df = pd.DataFrame(http_rows)

    # Deduplicate ssl/http by uid (take first record per uid) before left-joining onto conn
    ssl_cols = [c for c in ["uid", "server_name", "version", "ja4", "ja4s"] if c in ssl_df.columns]
    ssl_sub = ssl_df[ssl_cols].drop_duplicates(subset=["uid"], keep="first")

    merged = conn_df.merge(ssl_sub, on="uid", how="left")

    if not http_df.empty and "host" in http_df.columns:
        http_sub = http_df[["uid", "host"]].drop_duplicates(subset=["uid"], keep="first")
        merged = merged.merge(http_sub, on="uid", how="left")
    else:
        merged["host"] = np.nan

    # Unified target key: server_name (TLS/QUIC) -> http host -> destination IP
    merged["fqdn"] = merged["server_name"].fillna(merged["host"])

    out_rows: list[dict[str, Any]] = []
    for target, role in RITA_TARGETS:
        is_ip = all(ch.isdigit() or ch == "." for ch in target)
        if is_ip:
            sub = merged[merged["id.resp_h"] == target]
        else:
            sub = merged[merged["fqdn"] == target]

        n_conns = len(sub)
        total_dur = float(sub["duration"].fillna(0).sum()) if n_conns else 0.0
        orig_bytes = float(sub["orig_bytes"].fillna(0).sum()) if n_conns else 0.0
        resp_bytes = float(sub["resp_bytes"].fillna(0).sum()) if n_conns else 0.0
        byte_ratio = orig_bytes / (resp_bytes + 1.0) if n_conns else 0.0

        out_rows.append(
            {
                "Destination": target,
                "Role": role,
                "Conns": n_conns,
                "Total Dur (s)": round(total_dur, 2),
                "orig/(resp+1)": round(byte_ratio, 4),
                "Top JA4": top_non_empty(sub["ja4"]) if n_conns else "-",
                "Top JA4T": top_non_empty(sub["ja4t"]) if n_conns else "-",
                "Top JA4TS": top_non_empty(sub["ja4ts"]) if n_conns else "-",
                "Top JA4L": top_non_empty(sub["ja4l"]) if n_conns else "-",
                "Top JA4L_delta": top_non_empty(sub["ja4l_delta"]) if n_conns else "-",
            }
        )

    return pd.DataFrame(out_rows)


def main() -> None:
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 240)
    pd.set_option("display.max_colwidth", 80)

    print("=" * 120)
    print("PHAN TICH A: INTRA-FLOW BURST TIMING & FFT (tunneled_c2_beaconing_1hr.pcapng, TCP payload > 0, gap <= 0.5s)")
    print("=" * 120)
    df_a = run_analysis_a()
    print(df_a.to_string(index=False))

    print("\n" + "=" * 120)
    print("PHAN TICH B: DOI CHIEU JA4/JA4T/JA4L & HANH VI (logs_sliver_24h_json: conn.log LEFT JOIN ssl.log [+ http.log])")
    print("=" * 120)
    df_b = run_analysis_b()
    print(df_b.to_string(index=False))


if __name__ == "__main__":
    main()
