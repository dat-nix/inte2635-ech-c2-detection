#!/usr/bin/env python3
"""
Generate 300 DPI IEEE 3-panel figure for the 60-minute Evasion Boundary & Hard-Negative Experiment.

Output: ~/inte2635-c2/figures/fig4_evasion_boundary_60m.png
  Panel (a): Causal FFT_SNR accumulation from T = 5 -> 60 min (+ CIRA DoH reference)
  Panel (b): T = 60 min FFT_SNR & FFT_Max_Amp across Jitter 0%->80%->Lognormal
  Panel (c): WAN-fair & Combo (uTLS + WAN-fair) C2 Rank trajectory on WAN_plus_HardNeg (Gated_Total = 6)
"""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib_inte2635")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

BASE_DIR = Path("/home/datnix/inte2635-c2")
BOUNDARY_CSV = BASE_DIR / "results_evasion_boundary_60m.csv"
ACCUM_CSV = BASE_DIR / "results_evasion_accumulation_60m.csv"
OUT_PNG = BASE_DIR / "figures" / "fig4_evasion_boundary_60m.png"

SCEN_ORDER = [
    ("jitter_00", "0%\nJitter", "0% Jitter"),
    ("jitter_20", "20%\nJitter", "20% Jitter"),
    ("jitter_40", "40%\nJitter", "40% Jitter"),
    ("jitter_60", "60%\nJitter", "60% Jitter"),
    ("jitter_80", "80%\nJitter", "80% Jitter"),
    ("lognormal_nonstationary", "Lognormal\n(Non-stat.)", "Lognormal"),
]


def set_ieee_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
            "font.size": 8.5,
            "axes.titlesize": 9.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 8.5,
            "xtick.labelsize": 7.6,
            "ytick.labelsize": 7.6,
            "legend.fontsize": 6.9,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.linestyle": "--",
            "grid.alpha": 0.35,
            "savefig.dpi": 300,
        }
    )


def main() -> None:
    set_ieee_style()
    df_b = pd.read_csv(BOUNDARY_CSV)
    df_a = pd.read_csv(ACCUM_CSV)

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.2, 4.35))

    # ------------------------------------------------------------------
    # Panel (a): Causal FFT_SNR Accumulation (T = 5, 15, 30, 60 min)
    # ------------------------------------------------------------------
    palette = {
        "jitter_00": ("#B71C1C", "o", "-"),
        "jitter_20": ("#E65100", "s", "-"),
        "jitter_40": ("#F9A825", "^", "-"),
        "jitter_60": ("#2E7D32", "D", "--"),
        "jitter_80": ("#0277BD", "v", "--"),
        "lognormal_nonstationary": ("#6A1B9A", "X", "-."),
    }
    t_vals = sorted(df_a["Window_min"].unique())
    for sk, _, short in SCEN_ORDER:
        sub = df_a[df_a["Scenario"] == sk].sort_values("Window_min")
        col, mk, ls = palette[sk]
        ax1.plot(sub["Window_min"], sub["FFT_SNR"], color=col, marker=mk, ms=4.8, lw=1.7, linestyle=ls, label=short)

    cira_curve = df_a.groupby("Window_min", as_index=False)["CIRA_FFT_SNR_at_T"].first().sort_values("Window_min")
    ax1.plot(
        cira_curve["Window_min"],
        cira_curve["CIRA_FFT_SNR_at_T"],
        color="#333333",
        marker="*",
        ms=6.0,
        lw=1.5,
        linestyle=":",
        label="Benign CIRA DoH",
    )

    ax1.set_yscale("log")
    ax1.set_xticks(t_vals)
    ax1.set_xlim(2, 63)
    ax1.set_ylim(1.0, 320)
    ax1.set_xlabel("Observation Window T (minutes)")
    ax1.set_ylabel("Intra-flow FFT SNR (log scale)")
    ax1.set_title("(a) Causal FFT SNR Accumulation (5–60 min)")
    ax1.legend(loc="center right", bbox_to_anchor=(0.99, 0.56), ncol=2, frameon=True, framealpha=0.95, fontsize=6.4)

    # ------------------------------------------------------------------
    # Panel (b): T = 60 min FFT_SNR & FFT_Max_Amp vs. Jitter / Lognormal (log scale)
    # ------------------------------------------------------------------
    keys = [k for k, _, _ in SCEN_ORDER]
    x_lbls = [xl for _, xl, _ in SCEN_ORDER]
    x = np.arange(len(keys))

    sub_hn = df_b[df_b["Background"] == "WAN_plus_HardNeg"]
    d_wan = sub_hn[sub_hn["Condition"] == "WAN-fair (no ja4l_delta)"].set_index("Scenario").loc[keys]
    d_cmb = sub_hn[sub_hn["Condition"] == "Combo: uTLS + WAN-fair"].set_index("Scenario").loc[keys]
    d_full = sub_hn[sub_hn["Condition"] == "Full (G1+G2+G3)"].set_index("Scenario").loc[keys]

    snr60 = d_wan["FFT_SNR"].to_numpy(dtype=float)
    amp60 = d_wan["FFT_Max_Amp"].to_numpy(dtype=float)
    cira_snr60 = float(cira_curve.loc[cira_curve["Window_min"] == 60, "CIRA_FFT_SNR_at_T"].iloc[0])

    ax2_r = ax2.twinx()
    ax2_r.spines["top"].set_visible(False)
    ax2_r.grid(False)

    ax2.axvspan(1.65, 5.45, color="#FFEBEE", alpha=0.50, zorder=0)
    ax2.axvline(1.65, color="#B71C1C", linestyle=":", lw=1.2, zorder=1)

    c_snr = "#C0392B"
    c_amp = "#1F4E79"
    l1 = ax2.plot(x, snr60, color=c_snr, marker="o", ms=5.5, lw=2.0, label="FFT SNR (left, log)")
    l2 = ax2_r.plot(x, amp60, color=c_amp, marker="s", ms=5.0, lw=1.8, linestyle="--", label="FFT Max Amp (right, log)")
    l3 = ax2.axhline(cira_snr60, color="#333333", linestyle="-.", lw=1.2, label=f"CIRA DoH 60m SNR ({cira_snr60:.2f})")

    # Place red SNR labels cleanly below the red curve (so they never hit blue squares above)
    snr_pos = [
        (0.26, 215.6 * 1.15, "left", "bottom"),   # 215.6
        (0.00, 8.49 * 0.72, "center", "top"),     # 8.5
        (0.00, 4.57 * 0.72, "center", "top"),     # 4.6
        (0.00, 3.69 * 0.74, "center", "top"),     # 3.7
        (0.00, 3.93 * 0.74, "center", "top"),     # 3.9
        (0.00, 4.19 * 0.74, "center", "top"),     # 4.2
    ]
    for xi, yi, (dx, y_txt, ha, va) in zip(x, snr60, snr_pos):
        ax2.text(xi + dx, y_txt, f"{yi:.1f}", ha=ha, va=va, fontsize=6.9, color=c_snr, fontweight="bold")

    ax2.annotate(
        "FFT Evasion Boundary\n(Jitter ≥ 40% & Lognormal:\nSNR 3.7–4.6 ≤ Benign 4.58)",
        xy=(2.0, snr60[2]),
        xytext=(2.15, 22.0),
        fontsize=6.7,
        bbox=dict(boxstyle="round,pad=0.28", fc="#FFF8F6", ec="#B71C1C", lw=0.85),
        arrowprops=dict(arrowstyle="->", color="#B71C1C", lw=1.0, connectionstyle="arc3,rad=0.14"),
    )

    ax2.set_yscale("log")
    ax2_r.set_yscale("log")
    ax2.set_xticks(x)
    ax2.set_xticklabels(x_lbls, fontsize=7.0)
    ax2.set_xlim(-0.35, 5.45)
    ax2.set_ylim(1.6, 550.0)
    ax2_r.set_ylim(30.0, 12000.0)
    ax2.set_ylabel("FFT SNR at T = 60 min (left, log)", color=c_snr)
    ax2.tick_params(axis="y", labelcolor=c_snr)
    ax2_r.set_ylabel("FFT Max Amplitude at T = 60 min (right, log)", color=c_amp)
    ax2_r.tick_params(axis="y", labelcolor=c_amp)
    ax2.set_title("(b) 60-min Spectral Decay (Jitter → Lognormal)")
    lines = l1 + l2 + [l3]
    ax2.legend(lines, [l.get_label() for l in lines], loc="upper right", frameon=True, framealpha=0.95, fontsize=6.5)

    # ------------------------------------------------------------------
    # Panel (c): Rank Trajectory on WAN_plus_HardNeg (Gated_Total = 6)
    # ------------------------------------------------------------------
    gated_n = int(d_wan["Gated_Total"].iloc[0])
    wan_rk = d_wan["C2_Rank_Mean"].to_numpy(dtype=float)
    wan_sd = d_wan["C2_Rank_Std"].to_numpy(dtype=float)
    cmb_rk = d_cmb["C2_Rank_Mean"].to_numpy(dtype=float)
    cmb_sd = d_cmb["C2_Rank_Std"].to_numpy(dtype=float)
    cmb_rec = d_cmb["Recall"].to_numpy(dtype=float)
    full_rk = d_full["C2_Rank_Mean"].to_numpy(dtype=float)

    c_wan = "#1B5E20"
    c_cmb = "#8E24AA"
    c_full = "#455A64"

    ax3.axhspan(0.5, 3.0, color="#E8F5E9", alpha=0.45, zorder=0, label=f"Top-3 Zone (≤ 3/{gated_n})")
    ax3.axhspan(3.0, gated_n + 0.5, color="#FFEBEE", alpha=0.35, zorder=0)
    ax3.axhline(3.0, color="#2E7D32", linestyle="--", lw=1.0, alpha=0.8)
    ax3.axvline(1.65, color="#B71C1C", linestyle=":", lw=1.2, zorder=1)

    ax3.errorbar(x - 0.06, wan_rk, yerr=wan_sd, capsize=2.6, color=c_wan, marker="o", ms=5.2, lw=1.9, label="WAN-fair (no ja4l_delta)")
    ax3.errorbar(x + 0.06, cmb_rk, yerr=cmb_sd, capsize=2.6, color=c_cmb, marker="^", ms=5.2, lw=1.8, linestyle="--", label="Combo: uTLS + WAN-fair")
    ax3.plot(x, full_rk, color=c_full, marker="D", ms=4.2, lw=1.2, linestyle=":", alpha=0.85, label="Full (G1+G2+G3)")

    for xi, rk, sd, rc in zip(x, cmb_rk, cmb_sd, cmb_rec):
        tag = f"{rk:.1f}/{gated_n}\nR={rc:.1f}"
        ax3.text(xi + 0.06, rk + sd + 0.16, tag, ha="center", va="top", fontsize=6.3, color=c_cmb, fontweight="bold")

    ax3.set_xticks(x)
    ax3.set_xticklabels(x_lbls, fontsize=7.0)
    ax3.set_xlim(-0.4, 5.5)
    ax3.set_ylim(0.5, gated_n + 0.65)
    ax3.set_yticks(list(range(1, gated_n + 1)))
    ax3.set_yticklabels([f"{i}/{gated_n}" for i in range(1, gated_n + 1)])
    ax3.invert_yaxis()
    ax3.set_ylabel(f"C2 Anomaly Rank (out of {gated_n} Gated TLS)")
    ax3.set_title(f"(c) 60-min Rank on WAN + HardNeg (Gated={gated_n})")
    ax3.legend(loc="lower left", frameon=True, framealpha=0.95, fontsize=6.6)

    fig.suptitle(
        "60-Minute Red-Team Evasion Boundary & Hard-Negative Evaluation (Isolated TLS 1.3 Lab, WAN tc netem ~45 ms, Interval = 2.5 s)",
        fontsize=10.2,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    OUT_PNG.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT_PNG, dpi=300)
    plt.close(fig)
    print(f"Saved {OUT_PNG}")


if __name__ == "__main__":
    main()
