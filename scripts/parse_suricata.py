#!/usr/bin/env python3
"""Summarize Suricata 8.0.9 (ET Open default) offline alerts from eve.json into results_suricata.csv.

Separates actual ET Open threat/info rules from Suricata built-in packet decoder events
(e.g., NIC TX checksum offload `SURICATA TCPv4/IPv4 invalid checksum`).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

BASE_DIR = Path("/home/datnix/inte2635-c2")
TIMINGS_FILE = BASE_DIR / "suricata_timings.json"
OUT_CSV = BASE_DIR / "results_suricata.csv"

JOBS = [
    ("Sliver_24h", BASE_DIR / "logs_suricata_sliver" / "eve.json", "143.198.3.13"),
    ("Merlin_1h", BASE_DIR / "logs_suricata_merlin" / "eve.json", "24.199.110.233"),
]


def main() -> None:
    timings: dict[str, float] = {}
    if TIMINGS_FILE.exists():
        timings = json.loads(TIMINGS_FILE.read_text(encoding="utf-8"))

    rows: list[dict[str, Any]] = []
    for ds_name, eve_path, c2_ip in JOBS:
        et_alerts: list[dict[str, Any]] = []
        decoder_events = 0
        with eve_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("event_type") != "alert":
                    continue
                sig = str(rec.get("alert", {}).get("signature", ""))
                if sig.startswith("SURICATA "):
                    decoder_events += 1
                else:
                    et_alerts.append(rec)

        c2_alerts = [a for a in et_alerts if a.get("src_ip") == c2_ip or a.get("dest_ip") == c2_ip]
        fp_alerts = [a for a in et_alerts if a.get("src_ip") != c2_ip and a.get("dest_ip") != c2_ip]

        alerted_pairs = {(a.get("src_ip", ""), a.get("dest_ip", "")) for a in et_alerts}
        c2_pairs = {p for p in alerted_pairs if c2_ip in p}
        fp_pairs = alerted_pairs - c2_pairs

        c2_sigs = Counter(a.get("alert", {}).get("signature", "") for a in c2_alerts)
        fp_sigs = Counter(a.get("alert", {}).get("signature", "") for a in fp_alerts)

        tp = 1 if len(c2_alerts) > 0 else 0
        fp_unique = len(fp_pairs)
        precision = tp / (tp + fp_unique) if (tp + fp_unique) > 0 else 0.0
        recall = float(tp)

        rows.append(
            {
                "Dataset": ds_name,
                "C2_IP": c2_ip,
                "ET_Total_Alerts": len(et_alerts),
                "ET_C2_Alerts": len(c2_alerts),
                "ET_FP_Alerts": len(fp_alerts),
                "ET_FP_Unique_Pairs": fp_unique,
                "C2_Detected": "Yes" if tp else "No",
                "Precision": round(precision, 4),
                "Recall": round(recall, 4),
                "Decoder_Noise_Events": decoder_events,
                "Runtime_s": timings.get(ds_name, float("nan")),
                "C2_Matched_ET_Sigs": "; ".join(f"{s} (x{n})" for s, n in c2_sigs.most_common(3)) or "None",
                "Top_FP_ET_Sigs": "; ".join(f"{s} (x{n})" for s, n in fp_sigs.most_common(2)) or "None",
            }
        )

    df = pd.DataFrame(rows)
    df.to_csv(OUT_CSV, index=False)

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 260)
    pd.set_option("display.max_colwidth", 70)
    print("=" * 155)
    print("SURICATA 8.0.9 (ET OPEN 53,854 RULES) BASELINE RESULTS -> results_suricata.csv")
    print("=" * 155)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
