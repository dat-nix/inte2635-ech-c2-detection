#!/usr/bin/env python3
"""
Dual-Scale Decrypt-Free ECH-Resilient C2 Beacon Detector & Multi-Seed Ablation Study.

Evaluates Unfiltered and Gated (Encrypted TLS + >=10 bursts Persistence Gate) modes
across 10 random seeds on Sliver (Tunneled C2, 24h) and Merlin (HTTP/2 Data Jitter, 1h):
  (a) Baseline: RITA v5 (Beacon Score >= 0.8 and Overall High Severity)
  (b) Inter-flow only (Group 1)
  (c) Dual-Scale Timing (Group 1 + Group 2)
  (d) Full Proposed (Group 1 + Group 2 + Group 3 ECH-safe JA4/JA4T/JA4L)

Strict ECH simulation:
  - server_name (SNI), IP addresses, and Port numbers are NEVER used as ML features.
  - JA4 4th character ('d'/'i') is masked to 'x' (ja4_ech) before feature extraction.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dpkt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

BASE_DIR = Path("/home/datnix/inte2635-c2")
BURST_GAP_SEC = 0.5
FFT_DT_SEC = 0.25
PERSISTENCE_MIN_BURSTS = 10
IF_ESTIMATORS = 200
IF_CONTAMINATION_UNFILTERED = 0.05
IF_CONTAMINATION_GATED = 0.10
SEEDS = [0, 7, 13, 21, 42, 64, 99, 123, 256, 512]

GROUP1_FEATURES = [
    "conn_count",
    "total_duration",
    "iat_mean",
    "iat_std",
    "iat_cv",
    "iat_bowley_skew",
    "byte_ratio",
    "orig_bytes_cv",
    "resp_bytes_cv",
]

GROUP2_FEATURES = [
    "total_bursts",
    "burst_rate_per_min",
    "ibi_mean",
    "ibi_median",
    "ibi_cv",
    "fft_max_amp",
    "fft_snr",
]

GROUP3_FEATURES = [
    "ja4_ech_rarity",
    "unique_ja4t_count",
    "ja4l_delta",
]

FORBIDDEN_FEATURES = {
    "server_name",
    "orig_h",
    "resp_h",
    "ref_label",
    "is_c2",
    "dom_ja4_ech",
    "id.resp_p",
    "ja4",
    "has_tls",
}


@dataclass(frozen=True)
class DatasetSpec:
    name: str
    pcap_path: Path
    logs_json_dir: Path
    rita_results_path: Path
    c2_pair: tuple[str, str]


DATASETS = [
    DatasetSpec(
        name="Sliver_24h",
        pcap_path=BASE_DIR / "pcaps" / "tunneled_c2_beaconing_24hr.pcapng",
        logs_json_dir=BASE_DIR / "logs_sliver_24h_json",
        rita_results_path=BASE_DIR / "results_rita_24h.txt",
        c2_pair=("192.168.100.129", "143.198.3.13"),
    ),
    DatasetSpec(
        name="Merlin_1h",
        pcap_path=BASE_DIR / "pcaps" / "merlin_http2_d90_j3_1hr.pcapng",
        logs_json_dir=BASE_DIR / "logs_merlin_json",
        rita_results_path=BASE_DIR / "results_rita_merlin.txt",
        c2_pair=("10.0.0.4", "24.199.110.233"),
    ),
]


def is_internal_or_special(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def mask_ja4_for_ech(ja4: Any) -> str:
    if not isinstance(ja4, str):
        return ""
    s = ja4.strip()
    if len(s) >= 4:
        return s[:3] + "x" + s[4:]
    return s


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def safe_cv(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    arr = np.asarray(values, dtype=float)
    mean = float(np.mean(arr))
    if mean <= 0.0:
        return 0.0
    return float(np.std(arr, ddof=1) / mean)


def bowley_skewness(values: np.ndarray) -> float:
    if len(values) < 3:
        return 0.0
    q1, q2, q3 = np.percentile(values, [25, 50, 75])
    denom = q3 - q1
    if denom <= 1e-12:
        return 0.0
    return float((q3 + q1 - 2.0 * q2) / denom)


def extract_pcap_tcp_payload_timestamps(
    pcap_path: Path, valid_pairs: set[tuple[str, str]]
) -> dict[tuple[str, str], list[float]]:
    pair_ts: dict[tuple[str, str], list[float]] = defaultdict(list)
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
            if len(tcp.data) == 0:
                continue
            src = socket.inet_ntoa(ip.src)
            dst = socket.inet_ntoa(ip.dst)
            if (src, dst) in valid_pairs:
                pair_ts[(src, dst)].append(float(ts))
            elif (dst, src) in valid_pairs:
                pair_ts[(dst, src)].append(float(ts))
    return pair_ts


def compute_intraflow_features(timestamps: list[float]) -> dict[str, float]:
    if not timestamps:
        return {
            "total_bursts": 0.0,
            "burst_rate_per_min": 0.0,
            "ibi_mean": 0.0,
            "ibi_median": 0.0,
            "ibi_cv": 0.0,
            "fft_max_amp": 0.0,
            "fft_snr": 0.0,
        }

    ts = np.sort(np.asarray(timestamps, dtype=float))
    span = float(ts[-1] - ts[0])

    burst_starts = [float(ts[0])]
    last_t = float(ts[0])
    for t in ts[1:]:
        tf = float(t)
        if tf - last_t > BURST_GAP_SEC:
            burst_starts.append(tf)
        last_t = tf

    total_bursts = len(burst_starts)
    active_minutes = max(span / 60.0, 1.0 / 60.0)
    burst_rate_per_min = float(total_bursts / active_minutes)

    if total_bursts >= 2:
        ibis = np.diff(np.asarray(burst_starts, dtype=float))
        ibi_mean = float(np.mean(ibis))
        ibi_median = float(np.median(ibis))
        ibi_std = float(np.std(ibis, ddof=1)) if len(ibis) > 1 else 0.0
        ibi_cv = float(ibi_std / ibi_mean) if ibi_mean > 0 else 0.0
    else:
        ibi_mean = 0.0
        ibi_median = 0.0
        ibi_cv = 0.0

    fft_max_amp = 0.0
    fft_snr = 0.0
    if len(ts) >= 4 and span >= 2.0 * FFT_DT_SEC:
        n_bins = int(np.ceil(span / FFT_DT_SEC)) + 1
        idx = np.clip(((ts - ts[0]) / FFT_DT_SEC).astype(int), 0, n_bins - 1)
        series = np.bincount(idx, minlength=n_bins).astype(float)
        series -= np.mean(series)
        spec = np.abs(np.fft.rfft(series))
        freqs = np.fft.rfftfreq(len(series), d=FFT_DT_SEC)
        valid = np.where((freqs > 0) & ((1.0 / np.where(freqs > 0, freqs, np.inf)) <= span / 2.0))[0]
        if len(valid) > 0:
            valid_spec = spec[valid]
            fft_max_amp = float(np.max(valid_spec))
            med_spec = float(np.median(valid_spec))
            fft_snr = float(fft_max_amp / (med_spec + 1e-6))

    return {
        "total_bursts": float(total_bursts),
        "burst_rate_per_min": burst_rate_per_min,
        "ibi_mean": ibi_mean,
        "ibi_median": ibi_median,
        "ibi_cv": ibi_cv,
        "fft_max_amp": fft_max_amp,
        "fft_snr": fft_snr,
    }


def extract_dataset_features(spec: DatasetSpec) -> tuple[pd.DataFrame, dict[str, float]]:
    t0 = time.perf_counter()
    conn_rows = load_jsonl(spec.logs_json_dir / "conn.log")
    ssl_rows = load_jsonl(spec.logs_json_dir / "ssl.log")
    http_rows = load_jsonl(spec.logs_json_dir / "http.log")

    ssl_by_uid = {r["uid"]: r for r in ssl_rows if "uid" in r}
    http_by_uid = {r["uid"]: r for r in http_rows if "uid" in r}
    tls_pairs = {(r.get("id.orig_h", ""), r.get("id.resp_h", "")) for r in ssl_rows}

    pair_conns: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in conn_rows:
        orig_h = row.get("id.orig_h", "")
        resp_h = row.get("id.resp_h", "")
        if is_internal_or_special(orig_h) and not is_internal_or_special(resp_h):
            pair_conns[(orig_h, resp_h)].append(row)

    valid_pairs = set(pair_conns.keys())
    t_g1_end = time.perf_counter()

    t_g2_start = time.perf_counter()
    pair_pcap_ts = extract_pcap_tcp_payload_timestamps(spec.pcap_path, valid_pairs)
    t_g2_end = time.perf_counter()

    pair_ja4_ech_dominant: dict[tuple[str, str], str] = {}
    ja4_ech_pair_freq: Counter[str] = Counter()
    for pair, rows in pair_conns.items():
        ja4_ech_vals = []
        for r in rows:
            sr = ssl_by_uid.get(r.get("uid", ""))
            if sr and sr.get("ja4"):
                masked = mask_ja4_for_ech(sr["ja4"])
                if masked:
                    ja4_ech_vals.append(masked)
        if ja4_ech_vals:
            dom = Counter(ja4_ech_vals).most_common(1)[0][0]
            pair_ja4_ech_dominant[pair] = dom
            ja4_ech_pair_freq[dom] += 1
        else:
            pair_ja4_ech_dominant[pair] = ""

    records: list[dict[str, Any]] = []
    for pair, rows in sorted(pair_conns.items()):
        orig_h, resp_h = pair
        ts_sorted = np.sort(np.asarray([float(r.get("ts", 0.0)) for r in rows], dtype=float))
        durations = [float(r.get("duration") or 0.0) for r in rows]
        orig_bytes = [float(r.get("orig_bytes") or 0.0) for r in rows]
        resp_bytes = [float(r.get("resp_bytes") or 0.0) for r in rows]

        if len(ts_sorted) >= 2:
            iats = np.diff(ts_sorted)
            iat_mean = float(np.mean(iats))
            iat_std = float(np.std(iats, ddof=1)) if len(iats) > 1 else 0.0
            iat_cv = float(iat_std / iat_mean) if iat_mean > 0 else 0.0
            iat_skew = bowley_skewness(iats)
        else:
            iat_mean = 0.0
            iat_std = 0.0
            iat_cv = 0.0
            iat_skew = 0.0

        byte_ratio = float(sum(orig_bytes) / (sum(resp_bytes) + 1.0))
        g2 = compute_intraflow_features(pair_pcap_ts.get(pair, []))

        dom_ja4_ech = pair_ja4_ech_dominant[pair]
        ja4_ech_rarity = (1.0 / ja4_ech_pair_freq[dom_ja4_ech]) if dom_ja4_ech else 0.0
        unique_ja4t = {str(r.get("ja4t")).strip() for r in rows if str(r.get("ja4t") or "").strip()}
        ja4l_deltas: list[float] = []
        for r in rows:
            val = str(r.get("ja4l_delta") or "").strip()
            if val:
                try:
                    ja4l_deltas.append(float(val))
                except ValueError:
                    pass
        ja4l_delta_val = float(np.median(ja4l_deltas)) if ja4l_deltas else 0.0

        sni_counter = Counter(
            ssl_by_uid[r["uid"]].get("server_name")
            for r in rows
            if r.get("uid") in ssl_by_uid and ssl_by_uid[r["uid"]].get("server_name")
        )
        host_counter = Counter(
            http_by_uid[r["uid"]].get("host")
            for r in rows
            if r.get("uid") in http_by_uid and http_by_uid[r["uid"]].get("host")
        )
        ref_label = (
            sni_counter.most_common(1)[0][0]
            if sni_counter
            else (host_counter.most_common(1)[0][0] if host_counter else resp_h)
        )

        has_tls = bool(pair in tls_pairs or any(r.get("uid") in ssl_by_uid for r in rows))

        records.append(
            {
                "orig_h": orig_h,
                "resp_h": resp_h,
                "ref_label": ref_label,
                "is_c2": int(pair == spec.c2_pair),
                "has_tls": has_tls,
                "dom_ja4_ech": dom_ja4_ech or "-",
                # Group 1
                "conn_count": float(len(rows)),
                "total_duration": float(sum(durations)),
                "iat_mean": iat_mean,
                "iat_std": iat_std,
                "iat_cv": iat_cv,
                "iat_bowley_skew": iat_skew,
                "byte_ratio": byte_ratio,
                "orig_bytes_cv": safe_cv(orig_bytes),
                "resp_bytes_cv": safe_cv(resp_bytes),
                # Group 2
                **g2,
                # Group 3
                "ja4_ech_rarity": float(ja4_ech_rarity),
                "unique_ja4t_count": float(len(unique_ja4t)),
                "ja4l_delta": ja4l_delta_val,
            }
        )

    t_all_end = time.perf_counter()
    timings = {
        "g1_extract": t_g1_end - t0,
        "g2_pcap_extract": t_g2_end - t_g2_start,
        "total_extract": t_all_end - t0,
    }
    return pd.DataFrame(records), timings


def evaluate_rita_baseline(spec: DatasetSpec) -> list[dict[str, Any]]:
    df = pd.read_csv(spec.rita_results_path)
    c2_orig, c2_resp = spec.c2_pair

    is_c2_row = (df["Source IP"].astype(str) == c2_orig) & (df["Destination IP"].astype(str) == c2_resp)
    c2_indices = df.index[is_c2_row].tolist()

    # Baseline (a1): RITA v5 Beacon Score >= 0.8
    df_b = df.sort_values(by=["Beacon Score", "Long Connection Score"], ascending=False).reset_index(drop=True)
    b_c2_idx = df_b.index[
        (df_b["Source IP"].astype(str) == c2_orig) & (df_b["Destination IP"].astype(str) == c2_resp)
    ].tolist()
    b_rank = int(b_c2_idx[0] + 1) if b_c2_idx else -1
    b_alerts = df_b[df_b["Beacon Score"].astype(float) >= 0.8]
    b_tp = int(
        ((b_alerts["Source IP"].astype(str) == c2_orig) & (b_alerts["Destination IP"].astype(str) == c2_resp)).sum()
    )
    b_fp = int(len(b_alerts) - b_tp)
    b_prec = b_tp / (b_tp + b_fp) if (b_tp + b_fp) > 0 else 0.0

    # Baseline (a2): RITA v5 Overall High Severity
    h_rank = int(c2_indices[0] + 1) if c2_indices else -1
    h_alerts = df[df["Severity"].astype(str).str.lower() == "high"]
    h_tp = int(
        ((h_alerts["Source IP"].astype(str) == c2_orig) & (h_alerts["Destination IP"].astype(str) == c2_resp)).sum()
    )
    h_fp = int(len(h_alerts) - h_tp)
    h_prec = h_tp / (h_tp + h_fp) if (h_tp + h_fp) > 0 else 0.0

    return [
        {
            "Dataset": spec.name,
            "Mode": "Baseline",
            "Config": "RITA v5 (Beacon >= 0.8)",
            "Entities_Eval": len(df),
            "C2_Rank_Mean": float(b_rank),
            "C2_Rank_Std": 0.0,
            "C2_Rank_Fmt": f"{b_rank:.2f} ± 0.00",
            "Detect@Top1": "100%" if (b_tp > 0 and b_rank == 1) else "0%",
            "Detect@Top3": "100%" if (b_tp > 0 and 1 <= b_rank <= 3) else "0%",
            "FP_Mean": float(b_fp),
            "FP_Std": 0.0,
            "FP_Fmt": f"{b_fp:.2f} ± 0.00",
            "Precision": round(b_prec, 4),
            "Recall": round(float(b_tp), 4),
            "Runtime_s": np.nan,
        },
        {
            "Dataset": spec.name,
            "Mode": "Baseline",
            "Config": "RITA v5 (Overall High)",
            "Entities_Eval": len(df),
            "C2_Rank_Mean": float(h_rank),
            "C2_Rank_Std": 0.0,
            "C2_Rank_Fmt": f"{h_rank:.2f} ± 0.00",
            "Detect@Top1": "100%" if (h_tp > 0 and h_rank == 1) else "0%",
            "Detect@Top3": "100%" if (h_tp > 0 and 1 <= h_rank <= 3) else "0%",
            "FP_Mean": float(h_fp),
            "FP_Std": 0.0,
            "FP_Fmt": f"{h_fp:.2f} ± 0.00",
            "Precision": round(h_prec, 4),
            "Recall": round(float(h_tp), 4),
            "Runtime_s": np.nan,
        },
    ]


def run_iforest_multiseed(
    df: pd.DataFrame,
    feature_cols: list[str],
    dataset_name: str,
    mode: str,
    config_name: str,
    extract_time_s: float,
    gated: bool,
) -> tuple[dict[str, Any], pd.DataFrame]:
    """
    Runs IsolationForest across all 10 seeds.

    In Gated mode (TLS + >=10 bursts):
      - Scope the background model strictly to encrypted TLS pairs (has_tls == True),
        eliminating non-TLS HTTP/NTP noise while preserving a statistically well-posed
        normal TLS distribution (even when few pairs exceed 10 bursts, e.g., Merlin_1h).
      - Apply the persistence gate (total_bursts >= 10) to candidate ranking and alerting,
        eliminating transient 1-9 burst probes ("Symmetric Isolation").
    """
    assert FORBIDDEN_FEATURES.isdisjoint(set(feature_cols)), (
        f"Forbidden feature leaked: {FORBIDDEN_FEATURES & set(feature_cols)}"
    )

    if gated:
        base_df = df[df["has_tls"]].reset_index(drop=True)
        contamination = IF_CONTAMINATION_GATED
    else:
        base_df = df.reset_index(drop=True)
        contamination = IF_CONTAMINATION_UNFILTERED

    X_raw = base_df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    X_scaled = RobustScaler().fit_transform(X_raw)

    ranks: list[int] = []
    fps: list[int] = []
    precs: list[float] = []
    recs: list[float] = []
    seed_times: list[float] = []
    score_accum = np.zeros(len(base_df), dtype=float)
    alert_accum = np.zeros(len(base_df), dtype=float)

    for seed in SEEDS:
        t0 = time.perf_counter()
        model = IsolationForest(
            n_estimators=IF_ESTIMATORS,
            contamination=contamination,
            random_state=seed,
        )
        preds = model.fit_predict(X_scaled)
        scores = -model.score_samples(X_scaled)
        seed_times.append(time.perf_counter() - t0)

        score_accum += scores
        alert_accum += (preds == -1).astype(float)

        tmp = base_df[["orig_h", "resp_h", "is_c2", "total_bursts"]].copy()
        tmp["score"] = scores
        tmp["pred_alert"] = (preds == -1)

        if gated:
            cand = tmp[tmp["total_bursts"] >= PERSISTENCE_MIN_BURSTS].copy()
        else:
            cand = tmp

        cand = cand.sort_values(by="score", ascending=False).reset_index(drop=True)
        c2_idx = cand.index[cand["is_c2"] == 1].tolist()
        c2_rank = int(c2_idx[0] + 1) if c2_idx else -1
        ranks.append(c2_rank)

        alerts = cand[cand["pred_alert"]]
        tp = int(alerts["is_c2"].sum())
        fp = int(len(alerts) - tp)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        fps.append(fp)
        precs.append(prec)
        recs.append(float(tp))

    # Build mean-score consensus ranking across all 10 seeds
    ranked_all = base_df[
        [
            "orig_h",
            "resp_h",
            "ref_label",
            "is_c2",
            "has_tls",
            "dom_ja4_ech",
            "conn_count",
            "total_duration",
            "total_bursts",
            "fft_max_amp",
            "fft_snr",
            "ja4_ech_rarity",
        ]
    ].copy()
    ranked_all["mean_anomaly_score"] = score_accum / len(SEEDS)
    ranked_all["alert_rate"] = alert_accum / len(SEEDS)

    if gated:
        ranked = ranked_all[ranked_all["total_bursts"] >= PERSISTENCE_MIN_BURSTS].copy()
    else:
        ranked = ranked_all

    ranked = ranked.sort_values(by="mean_anomaly_score", ascending=False).reset_index(drop=True)
    ranked["rank"] = np.arange(1, len(ranked) + 1)

    rank_mean = float(np.mean(ranks))
    rank_std = float(np.std(ranks, ddof=0))
    fp_mean = float(np.mean(fps))
    fp_std = float(np.std(fps, ddof=0))
    prec_mean = float(np.mean(precs))
    rec_mean = float(np.mean(recs))
    top1_pct = int(round(100.0 * sum(1 for r in ranks if r == 1) / len(ranks)))
    top3_pct = int(round(100.0 * sum(1 for r in ranks if 1 <= r <= 3) / len(ranks)))
    avg_runtime = extract_time_s + float(np.mean(seed_times))

    metrics = {
        "Dataset": dataset_name,
        "Mode": mode,
        "Config": config_name,
        "Entities_Eval": len(ranked),
        "C2_Rank_Mean": round(rank_mean, 2),
        "C2_Rank_Std": round(rank_std, 2),
        "C2_Rank_Fmt": f"{rank_mean:.2f} ± {rank_std:.2f}",
        "Detect@Top1": f"{top1_pct}%",
        "Detect@Top3": f"{top3_pct}%",
        "FP_Mean": round(fp_mean, 2),
        "FP_Std": round(fp_std, 2),
        "FP_Fmt": f"{fp_mean:.2f} ± {fp_std:.2f}",
        "Precision": round(prec_mean, 4),
        "Recall": round(rec_mean, 4),
        "Runtime_s": round(avg_runtime, 3),
    }
    return metrics, ranked


def main() -> None:
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 240)
    pd.set_option("display.max_colwidth", 44)

    ablation_rows: list[dict[str, Any]] = []
    gated_full_rankings: dict[str, pd.DataFrame] = {}

    for spec in DATASETS:
        # (a) Baseline RITA v5
        ablation_rows.extend(evaluate_rita_baseline(spec))

        # Extract feature table once per dataset
        feat_df, timings = extract_dataset_features(spec)

        configs = [
            ("(b) Inter-flow (G1)", GROUP1_FEATURES, timings["g1_extract"]),
            (
                "(c) Dual-Scale Timing (G1+G2)",
                GROUP1_FEATURES + GROUP2_FEATURES,
                timings["g1_extract"] + timings["g2_pcap_extract"],
            ),
            (
                "(d) Full Proposed (G1+G2+G3 ECH)",
                GROUP1_FEATURES + GROUP2_FEATURES + GROUP3_FEATURES,
                timings["total_extract"],
            ),
        ]

        # Run both Unfiltered and Gated (TLS + >=10 bursts) across 10 seeds
        for mode_label, is_gated in [
            ("Unfiltered", False),
            ("Gated (TLS + >=10 bursts)", True),
        ]:
            for cname, fcols, ext_t in configs:
                metrics, ranked = run_iforest_multiseed(
                    feat_df,
                    fcols,
                    spec.name,
                    mode_label,
                    cname,
                    ext_t,
                    gated=is_gated,
                )
                ablation_rows.append(metrics)
                if is_gated and cname.startswith("(d)"):
                    gated_full_rankings[spec.name] = ranked
                    ranked.to_csv(BASE_DIR / f"ranking_gated_full_{spec.name.lower()}.csv", index=False)

    ablation_df = pd.DataFrame(ablation_rows)
    out_csv = BASE_DIR / "results_ablation_final.csv"
    ablation_df.to_csv(out_csv, index=False)

    print("=" * 145)
    print("FINAL MULTI-SEED (10 SEEDS) ABLATION STUDY RESULTS -> results_ablation_final.csv")
    print("=" * 145)
    display_cols = [
        "Dataset",
        "Mode",
        "Config",
        "Entities_Eval",
        "C2_Rank_Fmt",
        "Detect@Top1",
        "Detect@Top3",
        "FP_Fmt",
        "Precision",
        "Recall",
        "Runtime_s",
    ]
    print(ablation_df[display_cols].to_string(index=False))

    for ds_name, r_df in gated_full_rankings.items():
        print("\n" + "=" * 145)
        print(f"TOP 5 ANOMALIES - FULL PROPOSED GATED (TLS + >=10 BURSTS, 10-SEED MEAN) ON {ds_name}")
        print("=" * 145)
        cols = [
            "rank",
            "orig_h",
            "resp_h",
            "ref_label",
            "is_c2",
            "mean_anomaly_score",
            "alert_rate",
            "conn_count",
            "total_duration",
            "total_bursts",
            "fft_max_amp",
            "fft_snr",
            "ja4_ech_rarity",
            "dom_ja4_ech",
        ]
        top5 = r_df[cols].head(5).copy()
        top5["mean_anomaly_score"] = top5["mean_anomaly_score"].round(4)
        top5["alert_rate"] = (top5["alert_rate"] * 100).round(0).astype(int).astype(str) + "%"
        top5["total_duration"] = top5["total_duration"].round(2)
        top5["fft_max_amp"] = top5["fft_max_amp"].round(2)
        top5["fft_snr"] = top5["fft_snr"].round(2)
        top5["ja4_ech_rarity"] = top5["ja4_ech_rarity"].round(4)
        print(top5.to_string(index=False))


if __name__ == "__main__":
    main()
