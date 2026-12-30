#!/usr/bin/env python3
"""
60-Minute Adversarial Evasion Boundary & Hard-Negative Evaluation (Upgrade 1B-60m).

Workflow:
  1. Runs zeek-ja4 (-u 1000:1000, local ja4-zeek-scripts LogAscii::use_json=T) on all 8 PCAPs
     in lab_jitter_60m/pcaps/ (unless --skip-zeek is passed).
  2. Verifies and prints ja4, ja4_ech, ja4t, ja4l_delta, bursts, FFT stats of all 6 C2 flows
     and 2 Hard Negative flows (benign_api_agent, benign_doh_telemetry).
  3. Table 1 -> results_evasion_boundary_60m.csv:
     Evaluates 10 seeds, Gated (TLS + >=10 bursts), 4 conditions (Full, WAN-fair no ja4l_delta,
     Timing-Only, Combo: uTLS + WAN-fair) at T = 60 min across BOTH backgrounds:
       - WAN_only (10 real benign WAN TLS flows from Sliver_1h, Gated_Total = 4)
       - WAN_plus_HardNeg (10 WAN TLS + 2 lab Hard Negatives, Gated_Total = 6)
  4. Table 2 -> results_evasion_accumulation_60m.csv:
     Causal cumulative slicing at T in {5, 15, 30, 60} min for all 6 C2 scenarios, measuring
     Bursts, IBI_CV, FFT_Max_Amp, FFT_SNR, CIRA DoH baseline SNR at T, and WAN-fair / Combo
     rank against BOTH time-matched Same-T background and Full-60m background.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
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
import eval_latency  # noqa: E402

BASE_DIR = Path("/home/datnix/inte2635-c2")
LAB_60M_DIR = BASE_DIR / "lab_jitter_60m"
PCAP_BG_1H = BASE_DIR / "pcaps" / "tunneled_c2_beaconing_1hr.pcapng"
LOGS_BG_1H = BASE_DIR / "logs_sliver_json"

OUT_BOUNDARY_CSV = BASE_DIR / "results_evasion_boundary_60m.csv"
OUT_ACCUM_CSV = BASE_DIR / "results_evasion_accumulation_60m.csv"

SLIVER_C2_IP = "143.198.3.13"
SEEDS = detector.SEEDS
MIN_BURSTS = detector.PERSISTENCE_MIN_BURSTS
CONTAMINATION = detector.IF_CONTAMINATION_GATED  # 0.10

G12_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES
WAN_FAIR_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES + ["ja4_ech_rarity", "unique_ja4t_count"]
FULL_FEATURES = detector.GROUP1_FEATURES + detector.GROUP2_FEATURES + detector.GROUP3_FEATURES

C2_SCENARIOS = [
    ("jitter_00", "Jitter 0%"),
    ("jitter_20", "Jitter 20%"),
    ("jitter_40", "Jitter 40%"),
    ("jitter_60", "Jitter 60%"),
    ("jitter_80", "Jitter 80%"),
    ("lognormal_nonstationary", "Lognormal (Non-stat.)"),
]

HARD_NEGATIVES = [
    ("benign_api_agent", "HardNeg: API Agent (curl/H2)"),
    ("benign_doh_telemetry", "HardNeg: DoH/Telemetry (curl/H2)"),
]

ALL_PCAP_NAMES = [s for s, _ in C2_SCENARIOS] + [h for h, _ in HARD_NEGATIVES]
ACCUM_WINDOWS_MIN = [5, 15, 30, 60]


def run_zeek_on_all_lab_pcaps() -> None:
    uid = os.getuid()
    gid = os.getgid()
    pcaps_dir = LAB_60M_DIR / "pcaps"
    logs_root = LAB_60M_DIR / "logs_json"
    for name in ALL_PCAP_NAMES:
        pcap_file = pcaps_dir / f"{name}.pcap"
        if not pcap_file.exists():
            raise FileNotFoundError(f"Missing expected PCAP: {pcap_file}")
        out_dir = logs_root / name
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            "docker",
            "run",
            "--rm",
            "-u",
            f"{uid}:{gid}",
            "-v",
            f"{pcaps_dir}:/pcaps:ro",
            "-v",
            f"{out_dir}:/logs",
            "-w",
            "/logs",
            "zeek-ja4",
            "zeek",
            "-C",
            "-r",
            f"/pcaps/{name}.pcap",
            "local",
            "ja4-zeek-scripts",
            "LogAscii::use_json=T",
        ]
        subprocess.run(cmd, check=True)
    print(f"[zeek-ja4] Parsed all {len(ALL_PCAP_NAMES)} PCAPs into {logs_root}")


def load_tcp_payload_ts_single_pcap(pcap_path: Path) -> tuple[float, list[float]]:
    ts_list: list[float] = []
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
            if len(tcp.data) > 0:
                ts_list.append(tf)
    return t_min, ts_list


def extract_lab_entity_row(
    name: str,
    label: str,
    is_c2: int,
    max_window_min: float | None = None,
) -> dict[str, Any]:
    """Extract causal G1+G2+G3 features for a single isolated lab capture (full or sliced at max_window_min)."""
    pcap_path = LAB_60M_DIR / "pcaps" / f"{name}.pcap"
    logs_dir = LAB_60M_DIR / "logs_json" / name

    conn_all = [r for r in detector.load_jsonl(logs_dir / "conn.log") if r.get("proto") == "tcp"]
    ssl_all = detector.load_jsonl(logs_dir / "ssl.log")
    if not conn_all:
        raise RuntimeError(f"No TCP connections in {logs_dir / 'conn.log'}")

    t0_pcap, payload_ts_all = load_tcp_payload_ts_single_pcap(pcap_path)
    t0_conn = min(float(r.get("ts", t0_pcap)) for r in conn_all)
    t0 = min(t0_pcap, t0_conn)

    if max_window_min is not None:
        t_end = t0 + max_window_min * 60.0
        tcp_conns = [r for r in conn_all if float(r.get("ts", 0.0)) <= t_end]
        ssl_win = [r for r in ssl_all if float(r.get("ts", 0.0)) <= t_end]
        payload_ts = [t for t in payload_ts_all if t <= t_end]
        durations = [
            min(float(r.get("duration") or 0.0), max(0.0, t_end - float(r.get("ts", 0.0))))
            for r in tcp_conns
        ]
    else:
        tcp_conns = conn_all
        ssl_win = ssl_all
        payload_ts = payload_ts_all
        durations = [float(r.get("duration") or 0.0) for r in tcp_conns]

    ssl_by_uid = {r["uid"]: r for r in ssl_win if "uid" in r}
    orig_h = str(tcp_conns[0]["id.orig_h"]) if tcp_conns else "172.24.0.3"

    ts_sorted = np.sort(np.asarray([float(r.get("ts", 0.0)) for r in tcp_conns], dtype=float))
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
    g2 = detector.compute_intraflow_features(payload_ts)

    raw_ja4s = [str(sr["ja4"]) for r in tcp_conns if (sr := ssl_by_uid.get(r.get("uid", ""))) and sr.get("ja4")]
    dom_ja4_raw = Counter(raw_ja4s).most_common(1)[0][0] if raw_ja4s else "-"
    masked_ja4s = [detector.mask_ja4_for_ech(j) for j in raw_ja4s if detector.mask_ja4_for_ech(j)]
    dom_ja4_ech = Counter(masked_ja4s).most_common(1)[0][0] if masked_ja4s else "-"

    unique_ja4t = {str(r.get("ja4t")).strip() for r in tcp_conns if str(r.get("ja4t") or "").strip()}
    ja4l_deltas: list[float] = []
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
        "resp_h": f"lab60m-{name}",
        "ref_label": label,
        "is_c2": is_c2,
        "has_tls": True,
        "dom_ja4_raw": dom_ja4_raw,
        "dom_ja4_ech": dom_ja4_ech,
        "conn_count": float(len(tcp_conns)),
        "total_duration": float(sum(durations)),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_cv": iat_cv,
        "iat_bowley_skew": iat_skew,
        "byte_ratio": byte_ratio,
        "orig_bytes_cv": detector.safe_cv(orig_bytes),
        "resp_bytes_cv": detector.safe_cv(resp_bytes),
        **g2,
        "ja4_ech_rarity": 1.0,
        "unique_ja4t_count": float(len(unique_ja4t)),
        "ja4l_delta": ja4l_delta_val,
    }


def load_benign_wan_1h_full() -> pd.DataFrame:
    spec_1h = detector.DatasetSpec(
        name="Sliver_1h_bg",
        pcap_path=PCAP_BG_1H,
        logs_json_dir=LOGS_BG_1H,
        rita_results_path=BASE_DIR / "results_rita_24h.txt",
        c2_pair=("192.168.100.129", SLIVER_C2_IP),
    )
    df, _ = detector.extract_dataset_features(spec_1h)
    return df[df["is_c2"] == 0].copy().reset_index(drop=True)


def build_benign_wan_1h_window(
    conn_all: list[dict[str, Any]],
    ssl_all: list[dict[str, Any]],
    pair_pcap_all: dict[tuple[str, str], list[float]],
    t0: float,
    window_min: float,
) -> pd.DataFrame:
    t_end = t0 + window_min * 60.0
    wdf = eval_latency.build_window_features(conn_all, ssl_all, pair_pcap_all, t_end)
    wdf = wdf[wdf["resp_h"] != SLIVER_C2_IP].copy().reset_index(drop=True)
    wdf["is_c2"] = 0

    # Attach dom_ja4_ech from ssl records started on or before t_end
    ssl_win = [r for r in ssl_all if float(r.get("ts", 0.0)) <= t_end]
    pair_ja4: dict[tuple[str, str], list[str]] = defaultdict(list)
    for r in ssl_win:
        if r.get("ja4"):
            m = detector.mask_ja4_for_ech(r["ja4"])
            if m:
                pair_ja4[(r.get("id.orig_h", ""), r.get("id.resp_h", ""))].append(m)
    wdf["dom_ja4_ech"] = [
        Counter(pair_ja4[(o, d)]).most_common(1)[0][0] if pair_ja4[(o, d)] else "-"
        for o, d in zip(wdf["orig_h"], wdf["resp_h"])
    ]
    return wdf


def eval_injected(combined_df: pd.DataFrame, feature_cols: list[str]) -> tuple[dict[str, Any], pd.DataFrame]:
    df = combined_df.copy()
    freq = Counter(j for j in df["dom_ja4_ech"] if isinstance(j, str) and j not in ("", "-"))
    df["ja4_ech_rarity"] = [
        (1.0 / freq[j]) if (isinstance(j, str) and j not in ("", "-")) else 0.0
        for j in df["dom_ja4_ech"]
    ]

    tls_df = df[df["has_tls"]].reset_index(drop=True)
    X_raw = tls_df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=float)
    X_scaled = RobustScaler().fit_transform(X_raw)

    ranks: list[int] = []
    fps: list[int] = []
    precs: list[float] = []
    recs: list[float] = []
    c2_scores: list[float] = []
    c2_alert_hits = 0
    score_mat = np.zeros((len(SEEDS), len(tls_df)), dtype=float)
    alert_mat = np.zeros((len(SEEDS), len(tls_df)), dtype=float)

    for s_idx, seed in enumerate(SEEDS):
        model = IsolationForest(
            n_estimators=detector.IF_ESTIMATORS,
            contamination=CONTAMINATION,
            random_state=seed,
        )
        preds = model.fit_predict(X_scaled)
        scores = -model.score_samples(X_scaled)
        score_mat[s_idx] = scores
        alert_mat[s_idx] = (preds == -1).astype(float)

        tmp = tls_df[["is_c2", "total_bursts"]].copy()
        tmp["score"] = scores
        tmp["pred"] = preds == -1
        cand = tmp[tmp["total_bursts"] >= MIN_BURSTS].sort_values(by="score", ascending=False).reset_index(drop=True)
        c2_idx = cand.index[cand["is_c2"] == 1].tolist()
        rk = int(c2_idx[0] + 1) if c2_idx else -1
        ranks.append(rk)
        c2_scores.append(float(cand.loc[cand["is_c2"] == 1, "score"].iloc[0]))

        alerts = cand[cand["pred"]]
        tp = int(alerts["is_c2"].sum())
        c2_alert_hits += tp
        fp = int(len(alerts) - tp)
        fps.append(fp)
        precs.append(tp / (tp + fp) if (tp + fp) > 0 else 0.0)
        recs.append(float(tp))

    gated_view = tls_df[
        ["ref_label", "is_c2", "conn_count", "total_bursts", "ibi_cv", "fft_max_amp", "fft_snr", "ja4l_delta", "ja4_ech_rarity", "dom_ja4_ech"]
    ].copy()
    gated_view["mean_score"] = score_mat.mean(axis=0)
    gated_view["alert_rate"] = alert_mat.mean(axis=0)
    gated_view = gated_view[gated_view["total_bursts"] >= MIN_BURSTS].sort_values("mean_score", ascending=False).reset_index(drop=True)
    gated_view["rank"] = np.arange(1, len(gated_view) + 1)

    gated_total = len(gated_view)
    c2_rarity = float(tls_df.loc[tls_df["is_c2"] == 1, "ja4_ech_rarity"].iloc[0])

    summary = {
        "gated_total": gated_total,
        "c2_rarity": round(c2_rarity, 4),
        "c2_mean_score": round(float(np.mean(c2_scores)), 4),
        "rank_mean": round(float(np.mean(ranks)), 2),
        "rank_std": round(float(np.std(ranks, ddof=0)), 2),
        "rank_fmt": f"{np.mean(ranks):.2f} ± {np.std(ranks, ddof=0):.2f} / {gated_total}",
        "top1_pct": f"{int(round(100.0 * sum(1 for r in ranks if r == 1) / len(ranks)))}%",
        "top3_pct": f"{int(round(100.0 * sum(1 for r in ranks if 1 <= r <= 3) / len(ranks)))}%",
        "fp_fmt": f"{np.mean(fps):.2f} ± {np.std(fps, ddof=0):.2f}",
        "precision": round(float(np.mean(precs)), 4),
        "recall": round(float(np.mean(recs)), 4),
        "alert_rate": f"{int(round(100.0 * c2_alert_hits / len(SEEDS)))}%",
    }
    return summary, gated_view


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate 60-minute Evasion Boundary + Hard Negatives.")
    parser.add_argument("--skip-zeek", action="store_true", help="Skip re-running zeek-ja4 on lab PCAPs.")
    args = parser.parse_args()

    if not args.skip_zeek:
        run_zeek_on_all_lab_pcaps()

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 260)
    pd.set_option("display.max_colwidth", 42)

    # 1. Extract and verify all 8 60-minute lab captures (6 C2 + 2 Hard Negatives)
    c2_rows_full = {k: extract_lab_entity_row(k, f"Lab C2 ({k})", is_c2=1) for k, _ in C2_SCENARIOS}
    hn_rows_full = [extract_lab_entity_row(k, lbl, is_c2=0) for k, lbl in HARD_NEGATIVES]

    diag_df = pd.DataFrame(list(c2_rows_full.values()) + hn_rows_full)[
        ["ref_label", "conn_count", "total_duration", "total_bursts", "ibi_cv", "fft_max_amp", "fft_snr", "ja4l_delta", "dom_ja4_raw", "dom_ja4_ech"]
    ]
    print("\n" + "=" * 165)
    print("LAB 60-MINUTE FLOW DIAGNOSTICS (VERIFY DISTINCT ja4_ech FOR HARD NEGATIVES & REALISTIC WAN ja4l_delta)")
    print("=" * 165)
    print(diag_df.to_string(index=False))

    # 2. Load benign 1h WAN background & find most common benign browser ja4_ech
    wan_bg = load_benign_wan_1h_full()
    wan_tls = wan_bg[wan_bg["has_tls"]]
    ja4_counts = Counter(j for j in wan_tls["dom_ja4_ech"] if isinstance(j, str) and j not in ("", "-"))
    top_benign_ja4, top_benign_cnt = ja4_counts.most_common(1)[0]
    print(f"\nMost common benign browser ja4_ech in WAN 1h background: {top_benign_ja4} (pairs={top_benign_cnt})")

    wan_plus_hn_bg = pd.concat([wan_bg, pd.DataFrame(hn_rows_full)], ignore_index=True)

    # 3. TABLE 1: T = 60 min Boundary Evaluation across WAN_only (Gated=4) and WAN_plus_HardNeg (Gated=6)
    t1_rows: list[dict[str, Any]] = []
    lognorm_combo_view: pd.DataFrame | None = None

    for bg_name, bg_df in [("WAN_only", wan_bg), ("WAN_plus_HardNeg", wan_plus_hn_bg)]:
        for scen_key, scen_label in C2_SCENARIOS:
            c2_row = c2_rows_full[scen_key]
            comb_unspoofed = pd.concat([bg_df, pd.DataFrame([c2_row])], ignore_index=True)

            c2_spoofed = dict(c2_row)
            c2_spoofed["dom_ja4_ech"] = top_benign_ja4
            comb_spoofed = pd.concat([bg_df, pd.DataFrame([c2_spoofed])], ignore_index=True)

            for cfg_name, comb_df, fcols in [
                ("Full (G1+G2+G3)", comb_unspoofed, FULL_FEATURES),
                ("WAN-fair (no ja4l_delta)", comb_unspoofed, WAN_FAIR_FEATURES),
                ("Timing-Only (G1+G2)", comb_unspoofed, G12_FEATURES),
                ("Combo: uTLS + WAN-fair", comb_spoofed, WAN_FAIR_FEATURES),
            ]:
                res, gview = eval_injected(comb_df, fcols)
                t1_rows.append(
                    {
                        "Background": bg_name,
                        "Scenario": scen_key,
                        "Label": scen_label,
                        "Condition": cfg_name,
                        "Gated_Total": res["gated_total"],
                        "Bursts": int(c2_row["total_bursts"]),
                        "IBI_Mean_s": round(float(c2_row["ibi_mean"]), 3),
                        "IBI_CV": round(float(c2_row["ibi_cv"]), 3),
                        "FFT_Max_Amp": round(float(c2_row["fft_max_amp"]), 2),
                        "FFT_SNR": round(float(c2_row["fft_snr"]), 2),
                        "ja4l_delta": round(float(c2_row["ja4l_delta"]), 2),
                        "C2_ja4_ech_rarity": res["c2_rarity"],
                        "C2_Mean_Score": res["c2_mean_score"],
                        "C2_Rank_Mean": res["rank_mean"],
                        "C2_Rank_Std": res["rank_std"],
                        "C2_Rank": res["rank_fmt"],
                        "Detect@Top1": res["top1_pct"],
                        "Detect@Top3": res["top3_pct"],
                        "FP_Fmt": res["fp_fmt"],
                        "Precision": res["precision"],
                        "Recall": res["recall"],
                        "alert_rate": res["alert_rate"],
                    }
                )
                if bg_name == "WAN_plus_HardNeg" and scen_key == "lognormal_nonstationary" and cfg_name == "Combo: uTLS + WAN-fair":
                    lognorm_combo_view = gview

    df_t1 = pd.DataFrame(t1_rows)
    df_t1.to_csv(OUT_BOUNDARY_CSV, index=False)

    print("\n" + "=" * 170)
    print(f"TABLE 1: 60-MINUTE EVASION BOUNDARY (WAN_only vs. WAN_plus_HardNeg, 10 seeds) -> {OUT_BOUNDARY_CSV}")
    print("=" * 170)
    show_t1 = [
        "Background",
        "Scenario",
        "Condition",
        "Gated_Total",
        "Bursts",
        "IBI_CV",
        "FFT_Max_Amp",
        "FFT_SNR",
        "ja4l_delta",
        "C2_Mean_Score",
        "C2_Rank",
        "Detect@Top1",
        "Detect@Top3",
        "Recall",
    ]
    print(df_t1[show_t1].to_string(index=False))

    if lognorm_combo_view is not None:
        print("\n" + "=" * 145)
        print("DETAIL: WAN_plus_HardNeg (Gated_Total=6) RANKING FOR lognormal_nonstationary + Combo: uTLS + WAN-fair")
        print("=" * 145)
        print(lognorm_combo_view.to_string(index=False))

    # 4. TABLE 2: Causal Accumulation Curves at T in {5, 15, 30, 60} min
    conn_1h = detector.load_jsonl(LOGS_BG_1H / "conn.log")
    ssl_1h = detector.load_jsonl(LOGS_BG_1H / "ssl.log")
    valid_1h = {
        (r.get("id.orig_h", ""), r.get("id.resp_h", ""))
        for r in conn_1h
        if detector.is_internal_or_special(r.get("id.orig_h", ""))
        and not detector.is_internal_or_special(r.get("id.resp_h", ""))
        and r.get("id.resp_h") != SLIVER_C2_IP
    }
    t0_1h, pair_pcap_1h = eval_latency.load_all_tcp_payload_packets(PCAP_BG_1H, valid_1h)

    t2_rows: list[dict[str, Any]] = []
    for t_min in ACCUM_WINDOWS_MIN:
        wan_t = build_benign_wan_1h_window(conn_1h, ssl_1h, pair_pcap_1h, t0_1h, t_min)
        hn_t = [extract_lab_entity_row(k, lbl, is_c2=0, max_window_min=t_min) for k, lbl in HARD_NEGATIVES]
        bg_same_t = pd.concat([wan_t, pd.DataFrame(hn_t)], ignore_index=True)

        cira_sub = wan_t[wan_t["ref_label"] == "private.canadianshield.cira.ca"]
        cira_snr_t = round(float(cira_sub["fft_snr"].iloc[0]), 2) if not cira_sub.empty else 0.0
        cira_amp_t = round(float(cira_sub["fft_max_amp"].iloc[0]), 2) if not cira_sub.empty else 0.0
        max_benign_snr_t = round(float(bg_same_t[bg_same_t["has_tls"]]["fft_snr"].max()), 2)

        for scen_key, scen_label in C2_SCENARIOS:
            c2_t = extract_lab_entity_row(scen_key, f"Lab C2 ({scen_key})", is_c2=1, max_window_min=t_min)
            c2_t_spoof = dict(c2_t)
            c2_t_spoof["dom_ja4_ech"] = top_benign_ja4

            # Compare vs. Same-T causal background (WAN_plus_HardNeg sliced at same T)
            r_wan_samet, _ = eval_injected(pd.concat([bg_same_t, pd.DataFrame([c2_t])], ignore_index=True), WAN_FAIR_FEATURES)
            r_cmb_samet, _ = eval_injected(pd.concat([bg_same_t, pd.DataFrame([c2_t_spoof])], ignore_index=True), WAN_FAIR_FEATURES)

            # Compare vs. Full 60m background (WAN_plus_HardNeg at 60m, Gated=6)
            r_wan_60m, _ = eval_injected(pd.concat([wan_plus_hn_bg, pd.DataFrame([c2_t])], ignore_index=True), WAN_FAIR_FEATURES)
            r_cmb_60m, _ = eval_injected(pd.concat([wan_plus_hn_bg, pd.DataFrame([c2_t_spoof])], ignore_index=True), WAN_FAIR_FEATURES)

            t2_rows.append(
                {
                    "Window_min": t_min,
                    "Scenario": scen_key,
                    "Label": scen_label,
                    "Bursts": int(c2_t["total_bursts"]),
                    "IBI_Mean_s": round(float(c2_t["ibi_mean"]), 3),
                    "IBI_CV": round(float(c2_t["ibi_cv"]), 3),
                    "FFT_Max_Amp": round(float(c2_t["fft_max_amp"]), 2),
                    "FFT_SNR": round(float(c2_t["fft_snr"]), 2),
                    "CIRA_FFT_SNR_at_T": cira_snr_t,
                    "CIRA_FFT_Amp_at_T": cira_amp_t,
                    "Max_Benign_SNR_at_T": max_benign_snr_t,
                    "Gated_SameT": r_wan_samet["gated_total"],
                    "WAN_fair_Rank_vs_SameT": r_wan_samet["rank_fmt"],
                    "WAN_fair_Recall_vs_SameT": r_wan_samet["recall"],
                    "Combo_Rank_vs_SameT": r_cmb_samet["rank_fmt"],
                    "Combo_Recall_vs_SameT": r_cmb_samet["recall"],
                    "WAN_fair_Rank_vs_Full60m": r_wan_60m["rank_fmt"],
                    "WAN_fair_Recall_vs_Full60m": r_wan_60m["recall"],
                    "Combo_Rank_vs_Full60m": r_cmb_60m["rank_fmt"],
                    "Combo_Recall_vs_Full60m": r_cmb_60m["recall"],
                }
            )

    df_t2 = pd.DataFrame(t2_rows)
    df_t2.to_csv(OUT_ACCUM_CSV, index=False)

    print("\n" + "=" * 170)
    print(f"TABLE 2: CAUSAL ACCUMULATION OVER T in {{5, 15, 30, 60}} MIN -> {OUT_ACCUM_CSV}")
    print("=" * 170)
    show_t2 = [
        "Window_min",
        "Scenario",
        "Bursts",
        "IBI_CV",
        "FFT_Max_Amp",
        "FFT_SNR",
        "CIRA_FFT_SNR_at_T",
        "WAN_fair_Rank_vs_SameT",
        "WAN_fair_Recall_vs_SameT",
        "Combo_Rank_vs_SameT",
        "WAN_fair_Rank_vs_Full60m",
        "Combo_Rank_vs_Full60m",
    ]
    print(df_t2[show_t2].to_string(index=False))


if __name__ == "__main__":
    main()
