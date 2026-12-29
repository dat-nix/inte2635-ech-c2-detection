#!/usr/bin/env python3
"""
Red-Team Adversarial Evasion Boundary Evaluation (Upgrade 1B).

Injects each of 6 isolated real TLS 1.3 C2 lab captures (Jitter 0%, 20%, 40%, 60%, 80%,
and Non-Stationary Lognormal) into the real benign TLS background traffic from
tunneled_c2_beaconing_1hr.pcapng (excluding Sliver C2), and evaluates Full Proposed
(G1+G2+G3 ECH-safe, Gated TLS + >=10 bursts) across 10 seeds.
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
LAB_DIR = BASE_DIR / "lab_jitter"
PCAP_BG_1H = BASE_DIR / "pcaps" / "tunneled_c2_beaconing_1hr.pcapng"
LOGS_BG_1H = BASE_DIR / "logs_sliver_json"
OUT_CSV = BASE_DIR / "results_evasion_boundary.csv"

SLIVER_C2_IP = "143.198.3.13"
SEEDS = detector.SEEDS
MIN_BURSTS = detector.PERSISTENCE_MIN_BURSTS
CONTAMINATION = detector.IF_CONTAMINATION_GATED  # 0.10

G12_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES
FULL_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES + detector.GROUP3_FEATURES

SCENARIOS = [
    ("jitter_00", "Jitter 0%"),
    ("jitter_20", "Jitter 20%"),
    ("jitter_40", "Jitter 40%"),
    ("jitter_60", "Jitter 60%"),
    ("jitter_80", "Jitter 80%"),
    ("lognormal_nonstationary", "Lognormal (Non-stat.)"),
]


def load_benign_1h_background() -> pd.DataFrame:
    """Extract all real benign outbound pairs from tunneled_c2_beaconing_1hr.pcapng (excluding Sliver C2)."""
    spec_1h = detector.DatasetSpec(
        name="Sliver_1h_bg",
        pcap_path=PCAP_BG_1H,
        logs_json_dir=LOGS_BG_1H,
        rita_results_path=BASE_DIR / "results_rita_24h.txt",  # unused
        c2_pair=("192.168.100.129", SLIVER_C2_IP),
    )
    df, _ = detector.extract_dataset_features(spec_1h)
    benign = df[df["is_c2"] == 0].copy().reset_index(drop=True)
    return benign


def extract_lab_c2_row(scenario_name: str) -> dict[str, Any]:
    """Extract G1+G2+G3 features for a single isolated lab C2 TLS 1.3 capture."""
    pcap_path = LAB_DIR / "pcaps" / f"{scenario_name}.pcap"
    logs_dir = LAB_DIR / "logs_json" / scenario_name

    conn_rows = detector.load_jsonl(logs_dir / "conn.log")
    ssl_rows = detector.load_jsonl(logs_dir / "ssl.log")
    ssl_by_uid = {r["uid"]: r for r in ssl_rows if "uid" in r}

    # Filter to TCP connections (the single persistent TLS 1.3 tunnel)
    tcp_conns = [r for r in conn_rows if r.get("proto") == "tcp"]
    if not tcp_conns:
        raise RuntimeError(f"No TCP connections found in {logs_dir / 'conn.log'}")

    # Pick the primary TLS connection's (orig_h, resp_h)
    orig_h = str(tcp_conns[0]["id.orig_h"])
    resp_h = str(tcp_conns[0]["id.resp_h"])

    ts_sorted = np.sort(np.asarray([float(r.get("ts", 0.0)) for r in tcp_conns], dtype=float))
    durations = [float(r.get("duration") or 0.0) for r in tcp_conns]
    orig_bytes = [float(r.get("orig_bytes") or 0.0) for r in tcp_conns]
    resp_bytes = [float(r.get("resp_bytes") or 0.0) for r in tcp_conns]

    if len(ts_sorted) >= 2:
        iats = np.diff(ts_sorted)
        iat_mean = float(np.mean(iats))
        iat_std = float(np.std(iats, ddof=1)) if len(iats) > 1 else 0.0
        iat_cv = float(iat_std / iat_mean) if iat_mean > 0 else 0.0
        iat_skew = detector.bowley_skewness(iats)
    else:
        iat_mean = iat_std = iat_cv = iat_skew = 0.0

    byte_ratio = float(sum(orig_bytes) / (sum(resp_bytes) + 1.0))

    # Extract all TCP payload > 0 timestamps from the isolated lab pcap
    payload_ts: list[float] = []
    with pcap_path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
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
            if len(tcp.data) > 0:
                payload_ts.append(float(ts))

    g2 = detector.compute_intraflow_features(payload_ts)

    # ECH-safe JA4+ context
    ja4_ech_vals = []
    for r in tcp_conns:
        sr = ssl_by_uid.get(r.get("uid", ""))
        if sr and sr.get("ja4"):
            m = detector.mask_ja4_for_ech(sr["ja4"])
            if m:
                ja4_ech_vals.append(m)
    dom_ja4_ech = Counter(ja4_ech_vals).most_common(1)[0][0] if ja4_ech_vals else "-"

    unique_ja4t = {str(r.get("ja4t")).strip() for r in tcp_conns if str(r.get("ja4t") or "").strip()}
    ja4l_deltas = []
    for r in tcp_conns:
        val = str(r.get("ja4l_delta") or "").strip()
        if val:
            try:
                ja4l_deltas.append(float(val))
            except ValueError:
                pass
    ja4l_delta_val = float(np.median(ja4l_deltas)) if ja4l_deltas else 0.0

    return {
        "orig_h": orig_h,
        "resp_h": f"lab-{scenario_name}",
        "ref_label": f"Lab C2 ({scenario_name})",
        "is_c2": 1,
        "has_tls": True,
        "dom_ja4_ech": dom_ja4_ech,
        # Group 1
        "conn_count": float(len(tcp_conns)),
        "total_duration": float(sum(durations)),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_cv": iat_cv,
        "iat_bowley_skew": iat_skew,
        "byte_ratio": byte_ratio,
        "orig_bytes_cv": detector.safe_cv(orig_bytes),
        "resp_bytes_cv": detector.safe_cv(resp_bytes),
        # Group 2
        **g2,
        # Group 3 (rarity recomputed after merging with benign background)
        "ja4_ech_rarity": 1.0,
        "unique_ja4t_count": float(len(unique_ja4t)),
        "ja4l_delta": ja4l_delta_val,
    }


def eval_injected(
    combined_df: pd.DataFrame, feature_cols: list[str]
) -> dict[str, Any]:
    # Recompute network-wide ja4_ech rarity on combined (benign + injected C2)
    df = combined_df.copy()
    freq = Counter(j for j in df["dom_ja4_ech"] if isinstance(j, str) and j not in ("", "-"))
    df["ja4_ech_rarity"] = [
        (1.0 / freq[j]) if (isinstance(j, str) and j not in ("", "-")) else 0.0
        for j in df["dom_ja4_ech"]
    ]

    tls_df = df[df["has_tls"]].reset_index(drop=True)
    X_raw = tls_df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    X_scaled = RobustScaler().fit_transform(X_raw)

    ranks, fps, precs, recs = [], [], [], []
    for seed in SEEDS:
        model = IsolationForest(
            n_estimators=detector.IF_ESTIMATORS,
            contamination=CONTAMINATION,
            random_state=seed,
        )
        preds = model.fit_predict(X_scaled)
        scores = -model.score_samples(X_scaled)

        tmp = tls_df[["is_c2", "total_bursts"]].copy()
        tmp["score"] = scores
        tmp["pred"] = preds == -1
        cand = tmp[tmp["total_bursts"] >= MIN_BURSTS].sort_values(by="score", ascending=False).reset_index(drop=True)
        c2_idx = cand.index[cand["is_c2"] == 1].tolist()
        rk = int(c2_idx[0] + 1) if c2_idx else -1
        ranks.append(rk)

        alerts = cand[cand["pred"]]
        tp = int(alerts["is_c2"].sum())
        fp = int(len(alerts) - tp)
        fps.append(fp)
        precs.append(tp / (tp + fp) if (tp + fp) > 0 else 0.0)
        recs.append(float(tp))

    return {
        "rank_mean": round(float(np.mean(ranks)), 2),
        "rank_std": round(float(np.std(ranks, ddof=0)), 2),
        "rank_fmt": f"{np.mean(ranks):.2f} ± {np.std(ranks, ddof=0):.2f}",
        "top1_pct": int(round(100.0 * sum(1 for r in ranks if r == 1) / len(ranks))),
        "top3_pct": int(round(100.0 * sum(1 for r in ranks if 1 <= r <= 3) / len(ranks))),
        "fp_fmt": f"{np.mean(fps):.2f} ± {np.std(fps, ddof=0):.2f}",
        "precision": round(float(np.mean(precs)), 4),
        "recall": round(float(np.mean(recs)), 4),
        "gated_n": int((tls_df["total_bursts"] >= MIN_BURSTS).sum()),
    }


def main() -> None:
    benign_df = load_benign_1h_background()
    print(f"Loaded benign 1h background: total_pairs={len(benign_df)}, tls_pairs={int(benign_df['has_tls'].sum())}")

    rows: list[dict[str, Any]] = []
    for scen_key, scen_label in SCENARIOS:
        c2_row = extract_lab_c2_row(scen_key)
        combined = pd.concat([benign_df, pd.DataFrame([c2_row])], ignore_index=True)

        res_full = eval_injected(combined, FULL_FEATURES)
        res_timing = eval_injected(combined, G12_FEATURES)

        rows.append(
            {
                "Scenario": scen_key,
                "Label": scen_label,
                "Gated_TLS_N": res_full["gated_n"],
                "Bursts": int(c2_row["total_bursts"]),
                "IBI_Mean_s": round(float(c2_row["ibi_mean"]), 3),
                "IBI_CV": round(float(c2_row["ibi_cv"]), 3),
                "FFT_Max_Amp": round(float(c2_row["fft_max_amp"]), 2),
                "FFT_SNR": round(float(c2_row["fft_snr"]), 2),
                "C2_Rank_Mean": res_full["rank_mean"],
                "C2_Rank_Std": res_full["rank_std"],
                "C2_Rank_Fmt": res_full["rank_fmt"],
                "Detect@Top1": f"{res_full['top1_pct']}%",
                "Detect@Top3": f"{res_full['top3_pct']}%",
                "FP_Fmt": res_full["fp_fmt"],
                "Precision": res_full["precision"],
                "Recall": res_full["recall"],
                "Timing_Rank_Mean": res_timing["rank_mean"],
                "Timing_Rank_Fmt": res_timing["rank_fmt"],
                "Timing_Top1": f"{res_timing['top1_pct']}%",
                "Timing_Recall": res_timing["recall"],
            }
        )

    out_df = pd.DataFrame(rows)
    out_df.to_csv(OUT_CSV, index=False)

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 240)
    print("\n" + "=" * 155)
    print("ADVERSARIAL EVASION BOUNDARY RESULTS (interval=2.5s, duration=300s, 10 seeds) -> results_evasion_boundary.csv")
    print("=" * 155)
    show_cols = [
        "Scenario",
        "Bursts",
        "IBI_Mean_s",
        "IBI_CV",
        "FFT_Max_Amp",
        "FFT_SNR",
        "C2_Rank_Fmt",
        "Detect@Top1",
        "Detect@Top3",
        "Recall",
        "Timing_Rank_Fmt",
        "Timing_Top1",
        "Timing_Recall",
    ]
    print(out_df[show_cols].to_string(index=False))


if __name__ == "__main__":
    main()
