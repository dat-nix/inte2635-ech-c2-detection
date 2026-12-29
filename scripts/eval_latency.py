#!/usr/bin/env python3
"""
Early-Warning Detection Latency Evaluation on Sliver 1h Tunneled C2 Capture.

Evaluates cumulative time windows T = [5, 10, 15, 20, 30, 45, 60] minutes from capture start,
strictly without future lookahead, using the Gated Full Proposed (G1+G2+G3 ECH-safe) detector
across 10 random seeds.
"""

from __future__ import annotations

import socket
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import dpkt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detector  # noqa: E402

BASE_DIR = Path("/home/datnix/inte2635-c2")
PCAP_1H = BASE_DIR / "pcaps" / "tunneled_c2_beaconing_1hr.pcapng"
LOGS_1H_JSON = BASE_DIR / "logs_sliver_json"
OUT_CSV = BASE_DIR / "results_latency.csv"

C2_PAIR = ("192.168.100.129", "143.198.3.13")
WINDOWS_MIN = [5, 10, 15, 20, 30, 45, 60]
FULL_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES + detector.GROUP3_FEATURES


def load_all_tcp_payload_packets(pcap_path: Path, valid_pairs: set[tuple[str, str]]) -> tuple[float, dict[tuple[str, str], list[float]]]:
    pair_ts: dict[tuple[str, str], list[float]] = defaultdict(list)
    t_min = float("inf")
    with pcap_path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
        for ts, buf in reader:
            tf = float(ts)
            if tf < t_min:
                t_min = tf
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
            if (src, dst) in valid_pairs:
                pair_ts[(src, dst)].append(tf)
            elif (dst, src) in valid_pairs:
                pair_ts[(dst, src)].append(tf)
    return t_min, pair_ts


def build_window_features(
    conn_all: list[dict[str, Any]],
    ssl_all: list[dict[str, Any]],
    pair_pcap_all: dict[tuple[str, str], list[float]],
    t_end: float,
) -> pd.DataFrame:
    # Causal filtering: only records started on or before t_end
    conn_win = [r for r in conn_all if float(r.get("ts", 0.0)) <= t_end]
    ssl_win = [r for r in ssl_all if float(r.get("ts", 0.0)) <= t_end]
    ssl_by_uid = {r["uid"]: r for r in ssl_win if "uid" in r}
    tls_pairs = {(r.get("id.orig_h", ""), r.get("id.resp_h", "")) for r in ssl_win}

    pair_conns: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in conn_win:
        o = row.get("id.orig_h", "")
        d = row.get("id.resp_h", "")
        if detector.is_internal_or_special(o) and not detector.is_internal_or_special(d):
            pair_conns[(o, d)].append(row)

    # Pre-compute ja4_ech prevalence strictly within window T
    pair_ja4_dom: dict[tuple[str, str], str] = {}
    ja4_freq: Counter[str] = Counter()
    for pair, rows in pair_conns.items():
        vals = []
        for r in rows:
            sr = ssl_by_uid.get(r.get("uid", ""))
            if sr and sr.get("ja4"):
                m = detector.mask_ja4_for_ech(sr["ja4"])
                if m:
                    vals.append(m)
        if vals:
            dom = Counter(vals).most_common(1)[0][0]
            pair_ja4_dom[pair] = dom
            ja4_freq[dom] += 1
        else:
            pair_ja4_dom[pair] = ""

    records: list[dict[str, Any]] = []
    for pair, rows in sorted(pair_conns.items()):
        o, d = pair
        ts_sorted = np.sort(np.asarray([float(r.get("ts", 0.0)) for r in rows], dtype=float))
        # Clip duration causally at window boundary t_end
        durations = [
            min(float(r.get("duration") or 0.0), max(0.0, t_end - float(r.get("ts", 0.0))))
            for r in rows
        ]
        orig_bytes = [float(r.get("orig_bytes") or 0.0) for r in rows]
        resp_bytes = [float(r.get("resp_bytes") or 0.0) for r in rows]

        if len(ts_sorted) >= 2:
            iats = np.diff(ts_sorted)
            iat_mean = float(np.mean(iats))
            iat_std = float(np.std(iats, ddof=1)) if len(iats) > 1 else 0.0
            iat_cv = float(iat_std / iat_mean) if iat_mean > 0 else 0.0
            iat_skew = detector.bowley_skewness(iats)
        else:
            iat_mean = iat_std = iat_cv = iat_skew = 0.0

        byte_ratio = float(sum(orig_bytes) / (sum(resp_bytes) + 1.0))

        # Causal PCAP timestamps <= t_end
        win_ts = [t for t in pair_pcap_all.get(pair, []) if t <= t_end]
        g2 = detector.compute_intraflow_features(win_ts)

        dom_ja4 = pair_ja4_dom[pair]
        ja4_rarity = (1.0 / ja4_freq[dom_ja4]) if dom_ja4 else 0.0
        unique_ja4t = {str(r.get("ja4t")).strip() for r in rows if str(r.get("ja4t") or "").strip()}
        ja4l_deltas = []
        for r in rows:
            v = str(r.get("ja4l_delta") or "").strip()
            if v:
                try:
                    ja4l_deltas.append(float(v))
                except ValueError:
                    pass
        ja4l_delta_val = float(np.median(ja4l_deltas)) if ja4l_deltas else 0.0

        sni_counter = Counter(
            ssl_by_uid[r["uid"]].get("server_name")
            for r in rows
            if r.get("uid") in ssl_by_uid and ssl_by_uid[r["uid"]].get("server_name")
        )
        ref_label = sni_counter.most_common(1)[0][0] if sni_counter else d
        has_tls = bool(pair in tls_pairs or any(r.get("uid") in ssl_by_uid for r in rows))

        records.append(
            {
                "orig_h": o,
                "resp_h": d,
                "ref_label": ref_label,
                "is_c2": int(pair == C2_PAIR),
                "has_tls": has_tls,
                "conn_count": float(len(rows)),
                "total_duration": float(sum(durations)),
                "iat_mean": iat_mean,
                "iat_std": iat_std,
                "iat_cv": iat_cv,
                "iat_bowley_skew": iat_skew,
                "byte_ratio": byte_ratio,
                "orig_bytes_cv": detector.safe_cv(orig_bytes),
                "resp_bytes_cv": detector.safe_cv(resp_bytes),
                **g2,
                "ja4_ech_rarity": float(ja4_rarity),
                "unique_ja4t_count": float(len(unique_ja4t)),
                "ja4l_delta": ja4l_delta_val,
            }
        )
    return pd.DataFrame(records)


def main() -> None:
    conn_all = detector.load_jsonl(LOGS_1H_JSON / "conn.log")
    ssl_all = detector.load_jsonl(LOGS_1H_JSON / "ssl.log")

    valid_pairs = {
        (r.get("id.orig_h", ""), r.get("id.resp_h", ""))
        for r in conn_all
        if detector.is_internal_or_special(r.get("id.orig_h", ""))
        and not detector.is_internal_or_special(r.get("id.resp_h", ""))
    }
    t0, pair_pcap_all = load_all_tcp_payload_packets(PCAP_1H, valid_pairs)

    rows_out: list[dict[str, Any]] = []
    for t_min in WINDOWS_MIN:
        t_end = t0 + t_min * 60.0
        wdf = build_window_features(conn_all, ssl_all, pair_pcap_all, t_end)
        tls_df = wdf[wdf["has_tls"]].reset_index(drop=True)
        gated_df = tls_df[tls_df["total_bursts"] >= detector.PERSISTENCE_MIN_BURSTS].reset_index(drop=True)

        c2_row = tls_df[tls_df["is_c2"] == 1].iloc[0]
        benign_tls = tls_df[tls_df["is_c2"] == 0]
        if not benign_tls.empty:
            top_benign = benign_tls.sort_values(by="fft_max_amp", ascending=False).iloc[0]
            max_b_amp = float(top_benign["fft_max_amp"])
            max_b_snr = float(top_benign["fft_snr"])
            max_b_host = str(top_benign["ref_label"])
        else:
            max_b_amp = 0.0
            max_b_snr = 0.0
            max_b_host = "-"

        # Multi-seed Gated Full Proposed evaluation on window T
        X_raw = tls_df[FULL_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
        X_scaled = RobustScaler().fit_transform(X_raw)

        ranks_gated: list[int] = []
        ranks_all_tls: list[int] = []
        c2_scores: list[float] = []
        for seed in detector.SEEDS:
            model = IsolationForest(
                n_estimators=detector.IF_ESTIMATORS,
                contamination=detector.IF_CONTAMINATION_GATED,
                random_state=seed,
            )
            model.fit(X_scaled)
            sc = -model.score_samples(X_scaled)

            tmp = tls_df[["is_c2", "total_bursts"]].copy()
            tmp["score"] = sc
            tmp = tmp.sort_values(by="score", ascending=False).reset_index(drop=True)
            ranks_all_tls.append(int(tmp.index[tmp["is_c2"] == 1][0]) + 1)
            c2_scores.append(float(tmp.loc[tmp["is_c2"] == 1, "score"].iloc[0]))

            g = tmp[tmp["total_bursts"] >= detector.PERSISTENCE_MIN_BURSTS].reset_index(drop=True)
            ranks_gated.append(int(g.index[g["is_c2"] == 1][0]) + 1)

        amp_ratio = float(c2_row["fft_max_amp"]) / max(max_b_amp, 1.0)
        rows_out.append(
            {
                "Window_min": t_min,
                "Active_TLS_Pairs": len(tls_df),
                "Gated_TLS_Pairs": len(gated_df),
                "C2_Bursts": int(c2_row["total_bursts"]),
                "C2_IBI_CV": round(float(c2_row["ibi_cv"]), 3),
                "C2_FFT_Max_Amp": round(float(c2_row["fft_max_amp"]), 2),
                "C2_FFT_SNR": round(float(c2_row["fft_snr"]), 2),
                "Max_Benign_TLS_Amp": round(max_b_amp, 2),
                "Max_Benign_TLS_SNR": round(max_b_snr, 2),
                "Strongest_Benign_TLS": max_b_host,
                "Amp_Ratio_C2_Benign": round(amp_ratio, 2),
                "C2_Score_Mean": round(float(np.mean(c2_scores)), 4),
                "C2_Rank_AllTLS": f"{np.mean(ranks_all_tls):.2f} ± {np.std(ranks_all_tls):.2f}",
                "C2_Rank_Gated": f"{np.mean(ranks_gated):.2f} ± {np.std(ranks_gated):.2f}",
                "C2_Rank_Gated_Mean": round(float(np.mean(ranks_gated)), 2),
                "C2_Rank_AllTLS_Mean": round(float(np.mean(ranks_all_tls)), 2),
                "Rank1_Rate_Gated": f"{int(round(100.0 * sum(1 for r in ranks_gated if r == 1) / len(ranks_gated)))}%",
                "Top3_Rate_AllTLS": f"{int(round(100.0 * sum(1 for r in ranks_all_tls if r <= 3) / len(ranks_all_tls)))}%",
            }
        )

    res_df = pd.DataFrame(rows_out)
    res_df.to_csv(OUT_CSV, index=False)

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 240)
    print("=" * 155)
    print("EARLY-WARNING DETECTION LATENCY ON SLIVER 1H (results_latency.csv)")
    print("=" * 155)
    show_cols = [
        "Window_min",
        "Active_TLS_Pairs",
        "Gated_TLS_Pairs",
        "C2_Bursts",
        "C2_IBI_CV",
        "C2_FFT_Max_Amp",
        "C2_FFT_SNR",
        "Max_Benign_TLS_Amp",
        "Strongest_Benign_TLS",
        "Amp_Ratio_C2_Benign",
        "C2_Rank_AllTLS",
        "C2_Rank_Gated",
        "Rank1_Rate_Gated",
    ]
    print(res_df[show_cols].to_string(index=False))

    first_r1 = res_df[res_df["C2_Rank_Gated_Mean"] <= 1.0]
    first_t3 = res_df[res_df["C2_Rank_AllTLS_Mean"] <= 3.0]
    if not first_r1.empty:
        print(f"\nEarliest Rank #1 (Gated TLS): T = {int(first_r1['Window_min'].iloc[0])} min")
    if not first_t3.empty:
        print(f"Earliest Top-3 (All TLS, before persistence gate): T = {int(first_t3['Window_min'].iloc[0])} min")


if __name__ == "__main__":
    main()
