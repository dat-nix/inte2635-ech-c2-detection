#!/usr/bin/env python3
"""
Conference-Grade Stress Tests, Unsupervised Model Comparison, and Resource Profiling.

Experiments (reusing detector.py G1+G2+G3 + Gated TLS + >=10 bursts pipeline):
  1A. uTLS Spoofing Stress-Test -> results_utls_spoofing.csv
  3B. Model Comparison (IF vs. GMM vs. LOF) -> results_models_comparison.csv
  3C. Resource Profiling (Stage timings, packets/sec, Peak RAM via tracemalloc) -> results_profiling.csv
"""

from __future__ import annotations

import gc
import socket
import sys
import time
import tracemalloc
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import dpkt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.mixture import GaussianMixture
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detector  # noqa: E402

BASE_DIR = Path("/home/datnix/inte2635-c2")
FULL_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES + detector.GROUP3_FEATURES
SEEDS = detector.SEEDS
CONTAMINATION = detector.IF_CONTAMINATION_GATED  # 0.10 across all models on TLS scope
MIN_BURSTS = detector.PERSISTENCE_MIN_BURSTS  # 10


def evaluate_gated_scores(
    tls_df: pd.DataFrame,
    scores: np.ndarray,
    pre_gate_alerts: np.ndarray,
) -> tuple[int, int, float, float]:
    tmp = tls_df[["is_c2", "total_bursts"]].copy()
    tmp["score"] = scores
    tmp["alert"] = pre_gate_alerts.astype(bool)
    cand = tmp[tmp["total_bursts"] >= MIN_BURSTS].sort_values(by="score", ascending=False).reset_index(drop=True)
    c2_idx = cand.index[cand["is_c2"] == 1].tolist()
    c2_rank = int(c2_idx[0] + 1) if c2_idx else -1
    alerts = cand[cand["alert"]]
    tp = int(alerts["is_c2"].sum())
    fp = int(len(alerts) - tp)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = float(tp)
    return c2_rank, fp, prec, rec


def run_iforest_gated(tls_df: pd.DataFrame, X_scaled: np.ndarray) -> dict[str, Any]:
    ranks, fps, precs, recs, times = [], [], [], [], []
    for seed in SEEDS:
        t0 = time.perf_counter()
        model = IsolationForest(
            n_estimators=detector.IF_ESTIMATORS,
            contamination=CONTAMINATION,
            random_state=seed,
        )
        preds = model.fit_predict(X_scaled)
        scores = -model.score_samples(X_scaled)
        times.append(time.perf_counter() - t0)
        rk, fp, pr, rc = evaluate_gated_scores(tls_df, scores, preds == -1)
        ranks.append(rk)
        fps.append(fp)
        precs.append(pr)
        recs.append(rc)

    return {
        "C2_Rank_Mean": round(float(np.mean(ranks)), 2),
        "C2_Rank_Std": round(float(np.std(ranks, ddof=0)), 2),
        "C2_Rank_Fmt": f"{np.mean(ranks):.2f} ± {np.std(ranks, ddof=0):.2f}",
        "Detect@Top1": f"{int(round(100.0 * sum(1 for r in ranks if r == 1) / len(ranks)))}%",
        "Detect@Top3": f"{int(round(100.0 * sum(1 for r in ranks if 1 <= r <= 3) / len(ranks)))}%",
        "FP_Mean": round(float(np.mean(fps)), 2),
        "FP_Std": round(float(np.std(fps, ddof=0)), 2),
        "FP_Fmt": f"{np.mean(fps):.2f} ± {np.std(fps, ddof=0):.2f}",
        "Precision": round(float(np.mean(precs)), 4),
        "Recall": round(float(np.mean(recs)), 4),
        "ML_Runtime_s": round(float(np.mean(times)), 4),
    }


def run_gmm_gated(tls_df: pd.DataFrame, X_scaled: np.ndarray) -> dict[str, Any]:
    ranks, fps, precs, recs, times = [], [], [], [], []
    n_alerts_budget = max(1, int(np.ceil(CONTAMINATION * len(X_scaled))))
    for seed in SEEDS:
        t0 = time.perf_counter()
        gmm = GaussianMixture(
            n_components=2,
            covariance_type="diag",
            reg_covar=1e-4,
            random_state=seed,
        )
        gmm.fit(X_scaled)
        # Negative log-likelihood as anomaly score (higher = more anomalous)
        scores = -gmm.score_samples(X_scaled)
        # Equivalent top-contamination quantile threshold on TLS background
        thresh = np.partition(scores, -n_alerts_budget)[-n_alerts_budget]
        pre_alerts = scores >= thresh
        times.append(time.perf_counter() - t0)
        rk, fp, pr, rc = evaluate_gated_scores(tls_df, scores, pre_alerts)
        ranks.append(rk)
        fps.append(fp)
        precs.append(pr)
        recs.append(rc)

    return {
        "C2_Rank_Mean": round(float(np.mean(ranks)), 2),
        "C2_Rank_Std": round(float(np.std(ranks, ddof=0)), 2),
        "C2_Rank_Fmt": f"{np.mean(ranks):.2f} ± {np.std(ranks, ddof=0):.2f}",
        "Detect@Top1": f"{int(round(100.0 * sum(1 for r in ranks if r == 1) / len(ranks)))}%",
        "Detect@Top3": f"{int(round(100.0 * sum(1 for r in ranks if 1 <= r <= 3) / len(ranks)))}%",
        "FP_Mean": round(float(np.mean(fps)), 2),
        "FP_Std": round(float(np.std(fps, ddof=0)), 2),
        "FP_Fmt": f"{np.mean(fps):.2f} ± {np.std(fps, ddof=0):.2f}",
        "Precision": round(float(np.mean(precs)), 4),
        "Recall": round(float(np.mean(recs)), 4),
        "ML_Runtime_s": round(float(np.mean(times)), 4),
    }


def run_lof_gated(tls_df: pd.DataFrame, X_scaled: np.ndarray) -> dict[str, Any]:
    t0 = time.perf_counter()
    n_neighbors = min(10, len(X_scaled) - 1)
    lof = LocalOutlierFactor(
        n_neighbors=n_neighbors,
        novelty=False,
        contamination=CONTAMINATION,
    )
    preds = lof.fit_predict(X_scaled)
    scores = -lof.negative_outlier_factor_
    elapsed = time.perf_counter() - t0
    rk, fp, pr, rc = evaluate_gated_scores(tls_df, scores, preds == -1)

    return {
        "C2_Rank_Mean": float(rk),
        "C2_Rank_Std": 0.0,
        "C2_Rank_Fmt": f"{rk:.2f} ± 0.00",
        "Detect@Top1": "100%" if rk == 1 else "0%",
        "Detect@Top3": "100%" if 1 <= rk <= 3 else "0%",
        "FP_Mean": float(fp),
        "FP_Std": 0.0,
        "FP_Fmt": f"{fp:.2f} ± 0.00",
        "Precision": round(pr, 4),
        "Recall": round(rc, 4),
        "ML_Runtime_s": round(elapsed, 4),
    }


def run_utls_spoofing_experiment(feat_df: pd.DataFrame, spec: detector.DatasetSpec) -> list[dict[str, Any]]:
    tls_orig = feat_df[feat_df["has_tls"]].copy().reset_index(drop=True)
    assert detector.FORBIDDEN_FEATURES.isdisjoint(set(FULL_FEATURES))

    # Original (Before Spoofing)
    c2_orig_ja4 = str(tls_orig.loc[tls_orig["is_c2"] == 1, "dom_ja4_ech"].iloc[0])
    c2_orig_rarity = float(tls_orig.loc[tls_orig["is_c2"] == 1, "ja4_ech_rarity"].iloc[0])
    X_orig = RobustScaler().fit_transform(
        tls_orig[FULL_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    )
    res_orig = run_iforest_gated(tls_orig, X_orig)

    # Identify most common benign browser ja4_ech in the network (across all outbound pairs)
    benign_ja4_counts = Counter(
        j for j in feat_df.loc[feat_df["is_c2"] == 0, "dom_ja4_ech"] if isinstance(j, str) and j not in ("", "-")
    )
    top_benign_ja4, top_benign_cnt = benign_ja4_counts.most_common(1)[0]

    # Overwrite C2 ja4_ech with the most common benign browser ja4_ech & recompute network-wide rarity
    spoof_all = feat_df.copy()
    spoof_all.loc[spoof_all["is_c2"] == 1, "dom_ja4_ech"] = top_benign_ja4
    new_freq = Counter(j for j in spoof_all["dom_ja4_ech"] if isinstance(j, str) and j not in ("", "-"))
    spoof_all["ja4_ech_rarity"] = [
        (1.0 / new_freq[j]) if (isinstance(j, str) and j not in ("", "-")) else 0.0
        for j in spoof_all["dom_ja4_ech"]
    ]

    tls_spoof = spoof_all[spoof_all["has_tls"]].copy().reset_index(drop=True)
    c2_spoof_rarity = float(tls_spoof.loc[tls_spoof["is_c2"] == 1, "ja4_ech_rarity"].iloc[0])
    X_spoof = RobustScaler().fit_transform(
        tls_spoof[FULL_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    )
    res_spoof = run_iforest_gated(tls_spoof, X_spoof)

    return [
        {
            "Dataset": spec.name,
            "Condition": "Original (Unspoofed ECH JA4)",
            "C2_ja4_ech": c2_orig_ja4,
            "C2_ja4_ech_rarity": round(c2_orig_rarity, 4),
            "C2_Rank_Fmt": res_orig["C2_Rank_Fmt"],
            "Detect@Top1": res_orig["Detect@Top1"],
            "Detect@Top3": res_orig["Detect@Top3"],
            "FP_Fmt": res_orig["FP_Fmt"],
            "Precision": res_orig["Precision"],
            "Recall": res_orig["Recall"],
        },
        {
            "Dataset": spec.name,
            "Condition": f"uTLS Spoofed (Benign Browser, n={top_benign_cnt}+1)",
            "C2_ja4_ech": top_benign_ja4,
            "C2_ja4_ech_rarity": round(c2_spoof_rarity, 4),
            "C2_Rank_Fmt": res_spoof["C2_Rank_Fmt"],
            "Detect@Top1": res_spoof["Detect@Top1"],
            "Detect@Top3": res_spoof["Detect@Top3"],
            "FP_Fmt": res_spoof["FP_Fmt"],
            "Precision": res_spoof["Precision"],
            "Recall": res_spoof["Recall"],
        },
    ]


def _run_pipeline_once(spec: detector.DatasetSpec) -> tuple[dict[str, Any], pd.DataFrame]:
    t_total_start = time.perf_counter()

    # Stage 1: Zeek JSON log load + outbound grouping
    t1_start = time.perf_counter()
    conn_rows = detector.load_jsonl(spec.logs_json_dir / "conn.log")
    ssl_rows = detector.load_jsonl(spec.logs_json_dir / "ssl.log")
    http_rows = detector.load_jsonl(spec.logs_json_dir / "http.log")
    ssl_by_uid = {r["uid"]: r for r in ssl_rows if "uid" in r}
    http_by_uid = {r["uid"]: r for r in http_rows if "uid" in r}
    tls_pairs = {(r.get("id.orig_h", ""), r.get("id.resp_h", "")) for r in ssl_rows}

    pair_conns: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in conn_rows:
        o, d = row.get("id.orig_h", ""), row.get("id.resp_h", "")
        if detector.is_internal_or_special(o) and not detector.is_internal_or_special(d):
            pair_conns[(o, d)].append(row)
    valid_pairs = set(pair_conns.keys())
    t_zeek_load = time.perf_counter() - t1_start

    # Stage 2: dpkt Intra-flow parsing + packet counting + FFT/burst computation
    t2_start = time.perf_counter()
    total_packets = 0
    tcp_payload_packets = 0
    pair_ts: dict[tuple[str, str], list[float]] = defaultdict(list)
    with spec.pcap_path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
        for ts, buf in reader:
            total_packets += 1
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
                tcp_payload_packets += 1
            elif (dst, src) in valid_pairs:
                pair_ts[(dst, src)].append(float(ts))
                tcp_payload_packets += 1

    # Feature assembly (G1 + G2 FFT/Bursts + G3 ECH-safe)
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
        durations = [float(r.get("duration") or 0.0) for r in rows]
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
        g2 = detector.compute_intraflow_features(pair_ts.get(pair, []))
        dom_ja4 = pair_ja4_dom[pair]
        ja4_rarity = (1.0 / ja4_freq[dom_ja4]) if dom_ja4 else 0.0
        unique_ja4t = {str(r.get("ja4t")).strip() for r in rows if str(r.get("ja4t") or "").strip()}
        ja4l_deltas = []
        for r in rows:
            val = str(r.get("ja4l_delta") or "").strip()
            if val:
                try:
                    ja4l_deltas.append(float(val))
                except ValueError:
                    pass
        sni_c = Counter(
            ssl_by_uid[r["uid"]].get("server_name")
            for r in rows
            if r.get("uid") in ssl_by_uid and ssl_by_uid[r["uid"]].get("server_name")
        )
        host_c = Counter(
            http_by_uid[r["uid"]].get("host")
            for r in rows
            if r.get("uid") in http_by_uid and http_by_uid[r["uid"]].get("host")
        )
        ref_lbl = sni_c.most_common(1)[0][0] if sni_c else (host_c.most_common(1)[0][0] if host_c else d)
        has_tls = bool(pair in tls_pairs or any(r.get("uid") in ssl_by_uid for r in rows))
        records.append(
            {
                "orig_h": o,
                "resp_h": d,
                "ref_label": ref_lbl,
                "is_c2": int(pair == spec.c2_pair),
                "has_tls": has_tls,
                "dom_ja4_ech": dom_ja4 or "-",
                "conn_count": float(len(rows)),
                "total_duration": float(sum(durations)),
                "iat_mean": iat_mean,
                "iat_std": iat_std,
                "iat_cv": iat_cv,
                "iat_bowley_skew": iat_skew,
                "byte_ratio": float(sum(orig_bytes) / (sum(resp_bytes) + 1.0)),
                "orig_bytes_cv": detector.safe_cv(orig_bytes),
                "resp_bytes_cv": detector.safe_cv(resp_bytes),
                **g2,
                "ja4_ech_rarity": float(ja4_rarity),
                "unique_ja4t_count": float(len(unique_ja4t)),
                "ja4l_delta": float(np.median(ja4l_deltas)) if ja4l_deltas else 0.0,
            }
        )
    feat_df = pd.DataFrame(records)
    t_dpkt_and_feat = time.perf_counter() - t2_start

    # Stage 3: Single-run ML scoring (RobustScaler + IsolationForest, seed=42)
    t3_start = time.perf_counter()
    tls_df = feat_df[feat_df["has_tls"]].reset_index(drop=True)
    X_scaled = RobustScaler().fit_transform(
        tls_df[FULL_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    )
    model = IsolationForest(
        n_estimators=detector.IF_ESTIMATORS,
        contamination=CONTAMINATION,
        random_state=42,
    )
    model.fit_predict(X_scaled)
    _ = -model.score_samples(X_scaled)
    t_ml_score = time.perf_counter() - t3_start

    t_total = time.perf_counter() - t_total_start
    pcap_mb = spec.pcap_path.stat().st_size / (1024 * 1024)
    timing_row = {
        "Dataset": spec.name,
        "PCAP_Size_MB": round(pcap_mb, 2),
        "Total_Packets": total_packets,
        "TCP_Payload_Pkts": tcp_payload_packets,
        "Zeek_Load_s": round(t_zeek_load, 4),
        "dpkt_IntraFlow_s": round(t_dpkt_and_feat, 4),
        "ML_Scoring_s": round(t_ml_score, 4),
        "Total_Runtime_s": round(t_total, 4),
        "Throughput_pkt_s": round(total_packets / max(t_total, 1e-6), 1),
        "dpkt_Throughput_pkt_s": round(total_packets / max(t_dpkt_and_feat, 1e-6), 1),
    }
    return timing_row, feat_df


def profile_dataset_pipeline(spec: detector.DatasetSpec) -> tuple[dict[str, Any], pd.DataFrame]:
    """Pass 1: clean wall-clock timing (no tracemalloc overhead); Pass 2: Peak RAM via tracemalloc."""
    gc.collect()
    timing_row, feat_df = _run_pipeline_once(spec)

    gc.collect()
    tracemalloc.start()
    _run_pipeline_once(spec)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    timing_row["Peak_RAM_MB"] = round(peak_bytes / (1024 * 1024), 2)
    return timing_row, feat_df


def main() -> None:
    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 240)
    pd.set_option("display.max_colwidth", 48)

    spoof_rows: list[dict[str, Any]] = []
    model_rows: list[dict[str, Any]] = []
    prof_rows: list[dict[str, Any]] = []

    for spec in detector.DATASETS:
        # 3C: Resource Profiling (also produces feat_df cleanly)
        prof_row, feat_df = profile_dataset_pipeline(spec)
        prof_rows.append(prof_row)

        # 1A: uTLS Spoofing Stress-Test
        spoof_rows.extend(run_utls_spoofing_experiment(feat_df, spec))

        # 3B: 3-Model Comparison on identical Full Proposed Gated feature matrix
        tls_df = feat_df[feat_df["has_tls"]].reset_index(drop=True)
        X_scaled = RobustScaler().fit_transform(
            tls_df[FULL_FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
        )
        extract_s = prof_row["Zeek_Load_s"] + prof_row["dpkt_IntraFlow_s"]

        for model_name, fn in [
            ("IsolationForest (10 seeds)", run_iforest_gated),
            ("GaussianMixture (diag, k=2, 10 seeds)", run_gmm_gated),
            (f"LocalOutlierFactor (k={min(10, len(X_scaled)-1)})", run_lof_gated),
        ]:
            m = fn(tls_df, X_scaled)
            model_rows.append(
                {
                    "Dataset": spec.name,
                    "Model": model_name,
                    "Gated_Entities": int((tls_df["total_bursts"] >= MIN_BURSTS).sum()),
                    "C2_Rank": m["C2_Rank_Fmt"],
                    "Detect@Top1": m["Detect@Top1"],
                    "Detect@Top3": m["Detect@Top3"],
                    "FP": m["FP_Fmt"],
                    "Precision": m["Precision"],
                    "Recall": m["Recall"],
                    "ML_Time_s": m["ML_Runtime_s"],
                    "Total_Runtime_s": round(extract_s + m["ML_Runtime_s"], 3),
                }
            )

    df_spoof = pd.DataFrame(spoof_rows)
    df_models = pd.DataFrame(model_rows)
    df_prof = pd.DataFrame(prof_rows)

    df_spoof.to_csv(BASE_DIR / "results_utls_spoofing.csv", index=False)
    df_models.to_csv(BASE_DIR / "results_models_comparison.csv", index=False)
    df_prof.to_csv(BASE_DIR / "results_profiling.csv", index=False)

    print("=" * 145)
    print("EXPERIMENT 1A: uTLS SPOOFING STRESS-TEST -> results_utls_spoofing.csv")
    print("=" * 145)
    print(df_spoof.to_string(index=False))

    print("\n" + "=" * 145)
    print("EXPERIMENT 3B: UNSUPERVISED MODEL COMPARISON (IF vs. GMM vs. LOF) -> results_models_comparison.csv")
    print("=" * 145)
    print(df_models.to_string(index=False))

    print("\n" + "=" * 145)
    print("EXPERIMENT 3C: RESOURCE PROFILING (tracemalloc + perf_counter) -> results_profiling.csv")
    print("=" * 145)
    print(df_prof.to_string(index=False))


if __name__ == "__main__":
    main()
