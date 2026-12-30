#!/usr/bin/env python3
"""Generate IEEE-style 300 DPI figures (fig1, fig2, fig3) for Step 4."""

from __future__ import annotations

import os
import socket
from collections import defaultdict
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib_inte2635")

import dpkt
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

BASE_DIR = Path("/home/datnix/inte2635-c2")
PCAP_1H = BASE_DIR / "pcaps" / "tunneled_c2_beaconing_1hr.pcapng"
ABLATION_FINAL_CSV = BASE_DIR / "results_ablation_final.csv"
LATENCY_CSV = BASE_DIR / "results_latency.csv"
FIG_DIR = BASE_DIR / "figures"

LOCAL_IP = "192.168.100.129"
FFT_DT = 0.25


def set_ieee_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
            "font.size": 9,
            "axes.titlesize": 10,
            "axes.titleweight": "bold",
            "axes.labelsize": 9,
            "xtick.labelsize": 8,
            "ytick.labelsize": 8,
            "legend.fontsize": 7.6,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.linestyle": "--",
            "grid.alpha": 0.35,
            "savefig.dpi": 300,
        }
    )


def compute_spectrum(timestamps: list[float], dt: float = FFT_DT) -> tuple[np.ndarray, np.ndarray]:
    ts = np.sort(np.asarray(timestamps, dtype=float))
    span = float(ts[-1] - ts[0])
    n_bins = int(np.ceil(span / dt)) + 1
    idx = np.clip(((ts - ts[0]) / dt).astype(int), 0, n_bins - 1)
    series = np.bincount(idx, minlength=n_bins).astype(float)
    series -= np.mean(series)
    spec = np.abs(np.fft.rfft(series))
    freqs = np.fft.rfftfreq(len(series), d=dt)
    mask = freqs > 0
    return freqs[mask], spec[mask]


def generate_fig1() -> None:
    flow_ts: dict[tuple[str, int, int], list[float]] = defaultdict(list)
    ip_ts: dict[str, list[float]] = defaultdict(list)

    with PCAP_1H.open("rb") as fh:
        for ts, buf in dpkt.pcapng.Reader(fh):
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
                flow_ts[(dst, tcp.dport, tcp.sport)].append(float(ts))
                ip_ts[dst].append(float(ts))
            elif dst == LOCAL_IP:
                flow_ts[(src, tcp.sport, tcp.dport)].append(float(ts))
                ip_ts[src].append(float(ts))

    c2_ts = ip_ts["143.198.3.13"]
    push_ts = flow_ts[("34.107.243.93", 443, 58240)]
    cira_ts = ip_ts["149.112.121.10"]

    f_c2, s_c2 = compute_spectrum(c2_ts)
    f_push, s_push = compute_spectrum(push_ts)
    f_cira, s_cira = compute_spectrum(cira_ts)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.8))

    c_c2 = "#C0392B"
    c_cira = "#0072B2"
    c_push = "#2E7D32"

    m_c2 = f_c2 <= 0.5
    m_cira = f_cira <= 0.5
    m_push = f_push <= 0.5

    ax1.plot(f_c2[m_c2], s_c2[m_c2] + 0.1, color=c_c2, lw=1.0, alpha=0.92, label="Sliver C2 (143.198.3.13:11601)")
    ax1.plot(f_cira[m_cira], s_cira[m_cira] + 0.1, color=c_cira, lw=1.0, alpha=0.85, label="CIRA DoH (cira.ca:443)")
    ax1.plot(f_push[m_push], s_push[m_push] + 0.1, color=c_push, lw=1.1, alpha=0.85, label="Mozilla Push (push.services:443)")
    ax1.set_yscale("log")
    ax1.set_xlim(0, 0.5)
    ax1.set_ylim(0.8, 12000)
    ax1.set_xlabel("Frequency (Hz)")
    ax1.set_ylabel("FFT Amplitude (log scale)")
    ax1.set_title("(a) Wideband Intra-flow FFT Spectrum (0–0.5 Hz)")
    ax1.legend(loc="upper right", frameon=True, framealpha=0.95)

    z_c2 = (f_c2 >= 0.05) & (f_c2 <= 0.35)
    z_cira = (f_cira >= 0.05) & (f_cira <= 0.35)
    z_push = (f_push >= 0.05) & (f_push <= 0.35)

    ax2.plot(f_c2[z_c2], s_c2[z_c2], color=c_c2, lw=1.15, alpha=0.95, label="Sliver C2 (Tunneled TLS 1.3)")
    ax2.plot(f_cira[z_cira], s_cira[z_cira], color=c_cira, lw=1.1, alpha=0.85, label="CIRA DoH")
    ax2.plot(f_push[z_push], s_push[z_push], color=c_push, lw=1.1, alpha=0.85, label="Mozilla Push")

    peak_idx = np.argmax(s_c2[z_c2])
    peak_f = float(f_c2[z_c2][peak_idx])
    peak_a = float(s_c2[z_c2][peak_idx])
    peak_t = 1.0 / peak_f

    ax2.scatter([peak_f], [peak_a], color=c_c2, s=34, zorder=5)
    ax2.annotate(
        f"Dominant C2 Peak\nf = {peak_f:.3f} Hz (T = {peak_t:.2f} s)\nAmp = {peak_a:.1f}",
        xy=(peak_f, peak_a),
        xytext=(0.205, 1520),
        fontsize=7.6,
        bbox=dict(boxstyle="round,pad=0.32", fc="#FFF8F6", ec=c_c2, lw=0.85),
        arrowprops=dict(arrowstyle="->", color=c_c2, lw=1.05),
    )

    ax2.set_xlim(0.05, 0.35)
    ax2.set_ylim(0, peak_a * 1.25)
    ax2.set_xlabel("Frequency (Hz)")
    ax2.set_ylabel("FFT Amplitude (linear)")
    ax2.set_title("(b) Zoom on Beaconing Band (0.05–0.35 Hz)")
    ax2.legend(loc="upper right", frameon=True, framealpha=0.95, fontsize=7.4)

    fig.suptitle(
        "Intra-flow Encrypted Payload FFT Spectrum: Tunneled Sliver C2 vs. Benign TLS Flows (1h Capture)",
        fontsize=10.5,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    out_path = FIG_DIR / "fig1_fft_spectrum.png"
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved {out_path}")


def generate_fig2() -> None:
    df = pd.read_csv(ABLATION_FINAL_CSV)

    # Compare RITA baselines vs Gated (TLS + >=10 bursts) 10-seed ablation configs
    selections = [
        ("Baseline", "RITA v5 (Beacon >= 0.8)", "RITA v5\n(Beacon≥0.8)"),
        ("Baseline", "RITA v5 (Overall High)", "RITA v5\n(High Sev.)"),
        ("Gated (TLS + >=10 bursts)", "(b) Inter-flow (G1)", "(b) Inter-flow\n(G1, Gated)"),
        ("Gated (TLS + >=10 bursts)", "(c) Dual-Scale Timing (G1+G2)", "(c) Dual-Scale\n(G1+G2, Gated)"),
        ("Gated (TLS + >=10 bursts)", "(d) Full Proposed (G1+G2+G3 ECH)", "(d) Full ECH\n(G1–G3, Gated)"),
    ]

    def extract_series(ds_name: str) -> tuple[list[float], list[float], list[float], list[float], list[float]]:
        sub = df[df["Dataset"] == ds_name]
        fp_m, fp_s, rk_m, rk_s, rec = [], [], [], [], []
        for mode, cfg, _ in selections:
            row = sub[(sub["Mode"] == mode) & (sub["Config"] == cfg)].iloc[0]
            fp_m.append(float(row["FP_Mean"]))
            fp_s.append(float(row["FP_Std"]))
            rk_m.append(float(row["C2_Rank_Mean"]))
            rk_s.append(float(row["C2_Rank_Std"]))
            rec.append(float(row["Recall"]))
        return fp_m, fp_s, rk_m, rk_s, rec

    fp_sl, fp_sl_s, rk_sl, rk_sl_s, rec_sl = extract_series("Sliver_24h")
    fp_me, fp_me_s, rk_me, rk_me_s, rec_me = extract_series("Merlin_1h")

    labels = [lbl for _, _, lbl in selections]
    x = np.arange(len(labels))
    w = 0.37

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.35))
    c_sliver = "#1F4E79"
    c_merlin = "#D97706"

    # Panel (a): False Positives (mean ± std over 10 seeds)
    b1 = ax1.bar(
        x - w / 2,
        fp_sl,
        yerr=fp_sl_s,
        capsize=3,
        error_kw=dict(lw=0.9, capthick=0.9),
        width=w,
        color=c_sliver,
        edgecolor="#111111",
        lw=0.6,
        label="Sliver 24h (Tunneled C2)",
    )
    b2 = ax1.bar(
        x + w / 2,
        fp_me,
        yerr=fp_me_s,
        capsize=3,
        error_kw=dict(lw=0.9, capthick=0.9),
        width=w,
        color=c_merlin,
        edgecolor="#111111",
        lw=0.6,
        label="Merlin 1h (Data Jitter C2)",
    )

    for bar, val, err, r in zip(b1, fp_sl, fp_sl_s, rec_sl):
        tag = f"{val:.1f}\n({'Hit' if r >= 1.0 else 'Miss'})"
        col = "#1B5E20" if r >= 1.0 else "#B71C1C"
        ax1.text(bar.get_x() + bar.get_width() / 2 - 0.02, val + err + 0.16, tag, ha="center", va="bottom", fontsize=6.9, color=col, fontweight="bold")

    for bar, val, err, r in zip(b2, fp_me, fp_me_s, rec_me):
        tag = f"{val:.1f}\n({'Hit' if r >= 1.0 else 'Miss'})"
        col = "#1B5E20" if r >= 1.0 else "#B71C1C"
        ax1.text(bar.get_x() + bar.get_width() / 2 + 0.02, val + err + 0.16, tag, ha="center", va="bottom", fontsize=6.9, color=col, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=7.4)
    ax1.set_ylabel("False Positives (mean ± std, lower is better)")
    ax1.set_ylim(0, 8.9)
    ax1.set_title("(a) False Positive Alerts & C2 Detection Outcome")
    ax1.legend(loc="upper right", frameon=True, framealpha=0.95)

    # Panel (b): C2 Detection Rank (mean ± std over 10 seeds)
    r1 = ax2.bar(
        x - w / 2,
        rk_sl,
        yerr=rk_sl_s,
        capsize=3,
        error_kw=dict(lw=0.9, capthick=0.9),
        width=w,
        color=c_sliver,
        edgecolor="#111111",
        lw=0.6,
        label="Sliver 24h (13 gated TLS)",
    )
    r2 = ax2.bar(
        x + w / 2,
        rk_me,
        yerr=rk_me_s,
        capsize=3,
        error_kw=dict(lw=0.9, capthick=0.9),
        width=w,
        color=c_merlin,
        edgecolor="#111111",
        lw=0.6,
        label="Merlin 1h (2 gated TLS)",
    )

    ax2.axhspan(0, 3.2, color="#E8F5E9", alpha=0.65, zorder=0, label="Top-3 Detection Target")
    ax2.axhline(1.0, color="#1B5E20", linestyle=":", lw=1.1, zorder=1)
    ax2.axhline(3.0, color="#2E7D32", linestyle="--", lw=0.9, alpha=0.7, zorder=1)

    for bar, val, err, r in zip(r1, rk_sl, rk_sl_s, rec_sl):
        lbl = f"#{val:.1f}" + ("*" if r < 1.0 else "")
        ax2.text(bar.get_x() + bar.get_width() / 2 - 0.02, val + err + 0.32, lbl, ha="center", va="bottom", fontsize=7.2, fontweight="bold")

    for bar, val, err, r in zip(r2, rk_me, rk_me_s, rec_me):
        lbl = f"#{val:.1f}" + ("*" if r < 1.0 else "")
        ax2.text(bar.get_x() + bar.get_width() / 2 + 0.02, val + err + 0.32, lbl, ha="center", va="bottom", fontsize=7.2, fontweight="bold")

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=7.4)
    ax2.set_ylabel("C2 Anomaly Rank (mean ± std, lower is better)")
    ax2.set_ylim(0, 21.0)
    ax2.set_title("(b) C2 Anomaly Ranking (* = Missed under Alert Threshold)")
    ax2.legend(loc="upper right", frameon=True, framealpha=0.95)

    fig.suptitle(
        "Multi-Seed Ablation Study (10 Seeds): RITA v5 vs. Gated Dual-Scale ECH-Resilient Detector",
        fontsize=10.5,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    out_path = FIG_DIR / "fig2_ablation_comparison.png"
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved {out_path}")


def generate_fig3() -> None:
    df = pd.read_csv(LATENCY_CSV)
    t_vals = df["Window_min"].to_numpy(dtype=float)
    c2_amp = df["C2_FFT_Max_Amp"].to_numpy(dtype=float)
    benign_amp = df["Max_Benign_TLS_Amp"].to_numpy(dtype=float)
    c2_snr = df["C2_FFT_SNR"].to_numpy(dtype=float)
    benign_snr = df["Max_Benign_TLS_SNR"].to_numpy(dtype=float)
    rank_gated = df["C2_Rank_Gated_Mean"].to_numpy(dtype=float)
    rank_all = df["C2_Rank_AllTLS_Mean"].to_numpy(dtype=float)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 4.1))

    c_c2 = "#C0392B"
    c_benign = "#0072B2"
    c_rank = "#1B5E20"
    c_all = "#6A1B9A"

    # Panel (a): Peak FFT Amplitude Growth vs. Strongest Benign TLS Flow
    ax1.plot(t_vals, c2_amp, color=c_c2, marker="o", ms=5.5, lw=2.0, label="Sliver C2 (143.198.3.13:11601)")
    ax1.plot(t_vals, benign_amp, color=c_benign, marker="s", ms=5.0, lw=1.8, linestyle="--", label="Strongest Benign TLS (contile / CIRA)")
    ax1.fill_between(t_vals, benign_amp, c2_amp, color=c_c2, alpha=0.10, label="Spectral Separation Margin (11.6×–21.5×)")

    # Early Detection Point marker at T = 5 min
    ax1.axvline(5, color="#1B5E20", linestyle=":", lw=1.4)
    ax1.scatter([5], [c2_amp[0]], color="#1B5E20", s=75, zorder=6, marker="*", label="Early Detection Point (T = 5 min, Rank #1)")
    ax1.annotate(
        f"Early Detection (T = 5 min)\nC2 Amp = {c2_amp[0]:.1f} vs. Benign {benign_amp[0]:.1f}\n(21.5× ratio, Rank #1)",
        xy=(5, c2_amp[0]),
        xytext=(21, 560),
        fontsize=7.4,
        bbox=dict(boxstyle="round,pad=0.32", fc="#F1F8E9", ec="#1B5E20", lw=0.9),
        arrowprops=dict(arrowstyle="->", color="#1B5E20", lw=1.1, connectionstyle="arc3,rad=-0.12"),
    )

    ax1.set_xticks(t_vals)
    ax1.set_xlim(2, 63)
    ax1.set_ylim(0, max(c2_amp) * 1.15)
    ax1.set_xlabel("Observation Window T (minutes)")
    ax1.set_ylabel("Peak Intra-flow FFT Amplitude")
    ax1.set_title("(a) Intra-flow FFT Signal Growth over Time")
    ax1.legend(loc="upper left", frameon=True, framealpha=0.95, fontsize=7.1)

    # Panel (b): C2 Detection Rank (left axis) & Spectral SNR (right axis)
    ax2_r = ax2.twinx()
    ax2_r.spines["top"].set_visible(False)
    ax2_r.grid(False)

    ax2.axhspan(0.5, 3.0, color="#E8F5E9", alpha=0.55, zorder=0)
    l1 = ax2.plot(t_vals, rank_gated, color=c_rank, marker="o", ms=5.5, lw=2.0, label="C2 Rank (Gated TLS, mean)")
    l2 = ax2.plot(t_vals, rank_all, color=c_all, marker="^", ms=5.2, lw=1.6, linestyle="--", label="C2 Rank (All TLS, mean)")
    l3 = ax2_r.plot(t_vals, c2_snr, color=c_c2, marker="D", ms=4.8, lw=1.8, linestyle="-.", label="C2 FFT SNR (right axis)")
    l4 = ax2_r.plot(t_vals, benign_snr, color=c_benign, marker="v", ms=4.5, lw=1.3, linestyle=":", label="Max Benign SNR (right axis)")

    ax2.axvline(5, color="#1B5E20", linestyle=":", lw=1.4)
    ax2.set_xticks(t_vals)
    ax2.set_xlim(2, 63)
    ax2.set_ylim(0.5, 4.2)
    ax2.set_yticks([1, 2, 3, 4])
    ax2.invert_yaxis()
    ax2.set_xlabel("Observation Window T (minutes)")
    ax2.set_ylabel("C2 Anomaly Rank (1 = Top, higher is better)", color=c_rank)
    ax2.tick_params(axis="y", labelcolor=c_rank)

    ax2_r.set_ylim(0, max(max(c2_snr), max(benign_snr)) * 1.25)
    ax2_r.set_ylabel("Spectral SNR (Peak / Median)", color=c_c2)
    ax2_r.tick_params(axis="y", labelcolor=c_c2)

    lines = l1 + l2 + l3 + l4
    lbls = [l.get_label() for l in lines]
    ax2.legend(lines, lbls, loc="lower right", frameon=True, framealpha=0.95, fontsize=7.0)
    ax2.set_title("(b) Detection Rank Trajectory & Spectral SNR")

    fig.suptitle(
        "Early-Warning Detection Latency on Tunneled Sliver C2 (1h Capture, Causal Windows T = 5–60 min)",
        fontsize=10.5,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    out_path = FIG_DIR / "fig3_detection_latency.png"
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved {out_path}")


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    set_ieee_style()
    generate_fig1()
    generate_fig2()
    generate_fig3()


if __name__ == "__main__":
    main()
