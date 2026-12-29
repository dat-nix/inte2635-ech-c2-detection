# Decrypt-Free Dual-Scale C2 Beaconing Detection in TLS 1.3/ECH Traffic Using Intra-Flow Spectral Analysis and ECH-Safe JA4+ Fingerprinting

**Author:** Pham Minh Dat (Student ID: `s4139434`)  
**Course:** INTE2635 — Cyber Security Attack Analysis and Incident Response (Assignment 3)  
**Environment:** Gentoo Linux (16 GB RAM) — Fully containerized (`Docker`) + isolated Python virtual environment (`.venv`), zero host pollution.

---

## Overview

Modern Command-and-Control (C2) frameworks increasingly evade legacy network threat-hunting and IDS pipelines through three concurrent techniques:
1. **Protocol Tunneling (MITRE ATT&CK T1572):** Multiplexing periodic beacons inside a single persistent TLS 1.3 tunnel (e.g., Sliver over Ligolo-ng), reducing connection-level beacon scores in tools like RITA v5 to `0.000`.
2. **Payload Data Jitter & Padding:** Randomizing payload sizes (e.g., Merlin C2 over HTTP/2 with `4096 B` padding) to depress heuristic scores below `High` severity thresholds.
3. **TLS 1.3 & Encrypted Client Hello (ECH):** Encrypting payload and SNI metadata, blinding signature-based IDSs (Suricata ET Open) and SNI-dependent heuristics.

This repository provides the complete, reproducible investigation artifacts, scripts, containerized telemetry definitions, raw CSV measurements, and IEEE-style 300 DPI figures for a **Dual-Scale, Decrypt-Free, ECH-Resilient C2 Detector** combining:
- **Group 1 (Inter-flow Timing & Volume):** Connection count, duration, IAT statistics (mean, std, CV, Bowley skewness), upstream/downstream byte ratio, and byte-size CV from Zeek `conn.log`.
- **Group 2 (Intra-flow Burst & Spectral FFT):** Sub-flow encrypted TCP payload (`len > 0`) burst clustering (`gap <= 0.5 s`), burst density, Inter-Burst Interval (IBI) statistics, and `numpy.fft.rfft` peak amplitude (`fft_max_amp`) & peak-to-median SNR (`fft_snr`) via `dpkt`.
- **Group 3 (Strict ECH-Safe JA4+ Context):** Strictly excludes SNI (`server_name`), IPs, and Ports from ML inputs; masks the 4th character (`d`/`i`) of JA4 to `x` (`ja4_ech`) to prevent SNI-presence leakage; computes network-wide `ja4_ech` rarity alongside `ja4t` and `ja4l_delta`.
- **Encrypted & Persistence Gate:** Fits `RobustScaler + IsolationForest` on the encrypted TLS background (`has_tls == True`) and gates candidate alerts to persistent flows (`total_bursts >= 10`), eliminating transient non-beacon Symmetric Isolation false positives.

---

## Investigation Files & Artifacts

| Path | Category | Purpose |
| :--- | :--- | :--- |
| `Dockerfile.zeek` | Container Build | Builds `zeek-ja4` from `zeek/zeek:latest` (`9.0.2`) with `zeek/foxio/ja4-zeek-scripts` (`v1.0.0`) |
| `docker-compose.rita.yml` | Container Stack | Self-contained RITA v5 (`v5.1.3`) + ClickHouse (`26.8.38`) baseline without host `/etc/rita` writes |
| `requirements.txt` | Python Env | Exact pinned versions of Python dependencies for `.venv` |
| `scripts/explore_signals.py` | Step 4A | Intra-flow burst/FFT exploration on 1h Sliver PCAP and JA4+/behavioral comparison on 24h logs |
| `scripts/detector.py` | Core Detector | Dual-Scale ECH-Resilient detector & 10-seed Ablation Study (`Unfiltered` vs. `Gated`) |
| `scripts/eval_latency.py` | Early Warning | Causal cumulative window evaluation (`T = 5–60 min`) on 1h Sliver capture |
| `scripts/eval_stress_and_models.py` | Stress & Bench | Experiment 1A (uTLS spoofing), 3B (IF vs. GMM vs. LOF), and 3C (`tracemalloc` + throughput profiling) |
| `scripts/parse_suricata.py` | Baseline 2 | Parses Suricata `8.0.9` ET Open `eve.json`, separating ET threat rules from NIC checksum decoder noise |
| `scripts/eval_evasion_boundary.py` | Red-Team Lab | Injects 6 isolated TLS 1.3 lab captures (`0%–80%` jitter + Lognormal) into real benign TLS traffic |
| `scripts/generate_figures.py` | Visualization | Generates all four 300 DPI IEEE-style figures (`fig1`–`fig4`) |
| `lab_jitter/Dockerfile.c2lab` | Isolated Lab | Lightweight Debian/Python 3.12 + `tcpdump` + `openssl` container for air-gapped `--internal` lab |
| `lab_jitter/c2_server.py` | Isolated Lab | TLS 1.3-only persistent tunnel server (self-signed cert, 6 dedicated scenario ports) |
| `lab_jitter/c2_implant.py` | Isolated Lab | TLS 1.3 C2 implant generating 6 parallel jitter profiles (`0%–80%` Uniform & Non-Stationary Lognormal) |
| `lab_jitter/run_capture.sh` | Isolated Lab | Orchestrates `--internal` Docker network (`c2-isolated-net`), 6 parallel `tcpdump` captures, and auto-cleanup |
| `results_rita_24h.txt` | Baseline Output | RITA v5 non-interactive CSV analysis of `Sliver_24h` |
| `results_rita_merlin.txt` | Baseline Output | RITA v5 non-interactive CSV analysis of `Merlin_1h` |
| `results_suricata.csv` | Baseline Output | Suricata `8.0.9` (53,854 ET Open rules) detection summary on `Sliver_24h` & `Merlin_1h` |
| `results_ablation.csv` | Experiment Output | Initial single-seed (`seed=42`) unfiltered ablation study |
| `results_ablation_final.csv` | Experiment Output | Final 10-seed (`Unfiltered` & `Gated`) ablation study across `Sliver_24h` & `Merlin_1h` |
| `ranking_full_*.csv` | Experiment Output | Full unfiltered entity anomaly rankings for `Sliver_24h` and `Merlin_1h` |
| `ranking_gated_full_*.csv` | Experiment Output | Final 10-seed consensus gated TLS rankings for `Sliver_24h` and `Merlin_1h` |
| `results_latency.csv` | Experiment Output | Causal Early-Warning Detection Latency measurements (`T = 5, 10, 15, 20, 30, 45, 60 min`) |
| `results_utls_spoofing.csv` | Experiment Output | uTLS browser-fingerprint spoofing stress-test results (10 seeds) |
| `results_models_comparison.csv` | Experiment Output | Unsupervised model comparison (`IsolationForest` vs. `GaussianMixture` vs. `LocalOutlierFactor`) |
| `results_profiling.csv` | Experiment Output | Stage-by-stage latency, throughput (`packets/s`), and `Peak_RAM_MB` profiling |
| `results_evasion_boundary.csv` | Experiment Output | Adversarial Evasion Boundary measurements across 6 isolated TLS 1.3 lab captures |
| `figures/fig1_fft_spectrum.png` | IEEE Figure | Intra-flow FFT spectrum: Tunneled Sliver C2 vs. CIRA DoH & Mozilla Push (300 DPI) |
| `figures/fig2_ablation_comparison.png` | IEEE Figure | 10-seed Ablation Study: False Positives & C2 Anomaly Rank across `Sliver_24h` & `Merlin_1h` (300 DPI) |
| `figures/fig3_detection_latency.png` | IEEE Figure | Early-Warning FFT signal growth, SNR, and rank trajectory over `T = 5–60 min` (300 DPI) |
| `figures/fig4_evasion_boundary.png` | IEEE Figure | Red-Team Evasion Boundary: FFT SNR/Amp decay & C2 Rank across `0%–80%` Jitter and Lognormal (300 DPI) |

---

## Datasets & Integrity Verification

Large binary `.pcap` / `.pcapng` files and raw Zeek/Suricata logs are intentionally excluded via `.gitignore` to keep the repository lightweight. Download the official public captures from Active Countermeasures and place them in `pcaps/`:

### 1. Public Datasets (Active Countermeasures — *Malware of the Day*)

- **Dataset 1 — Tunneled C2 Beaconing (Ligolo-ng + Sliver over TLS 1.3):**  
  Source: [Active Countermeasures — Malware of the Day: Tunneled C2 Beaconing](https://www.activecountermeasures.com/malware-of-the-day-tunneled-c2-beaconing/)  
  C2 Flow: `192.168.100.129 -> 143.198.3.13:11601` (single persistent TLS 1.3 tunnel, no SNI, 5 s Sliver beacon with 60% jitter multiplexed inside).
- **Dataset 2 — Merlin C2 Data Jitter (HTTP/2 over TLS 1.3 with Payload Padding):**  
  Source: [Active Countermeasures — Malware of the Day](https://www.activecountermeasures.com/malware-of-the-day/) (*Merlin C2 Data Jitter*, Feb 2025)  
  C2 Flow: `10.0.0.4 -> 24.199.110.233:443` (40 TLS 1.3 HTTP/2 connections, 90 s delay, 3 s jitter, 4,096 B random payload padding).

| Filename (`pcaps/`) | Size | Format | SHA-256 Checksum (Verified) |
| :--- | :---: | :---: | :--- |
| `tunneled_c2_beaconing_1hr.pcapng` | 6.0 MB | PCAPNG v1.0 | `d78422277a974fc5c5bc1bf056de9db867edcfe387f5825fe159dd5fb5a4a75a` |
| `tunneled_c2_beaconing_24hr.pcapng` | 109.1 MB | PCAPNG v1.0 | `991a6c0672eac7bd3527f79c90d025c3d12a8fc12993e5b6b6bd8ca1490f2c2a` |
| `merlin_http2_d90_j3_1hr.pcapng` | 82.4 MB | libpcap v2.4 | `26449099bd5f81422b95244d9f40177ae057fb7f99628eaa38c87eec44e6bd50` |

Verify checksums after downloading:
```bash
sha256sum pcaps/*.pcapng
```

### 2. Isolated Red-Team Jitter Lab (`lab_jitter/`)

To evaluate the adversarial evasion boundary safely with real encrypted TLS 1.3 traffic and zero external network access, `lab_jitter/run_capture.sh` creates an air-gapped Docker `--internal` network (`c2-isolated-net`) connecting `c2-server` and `c2-implant`. Six parallel persistent TLS 1.3 (`TLS_AES_256_GCM_SHA384`) tunnels exchange randomized `180–350 B` / `120–260 B` encrypted payloads over `300 s` (5 minutes) with base `interval = 2.5 s`:
1. `jitter_00.pcap` — Uniform Jitter 0% (121 bursts)
2. `jitter_20.pcap` — Uniform Jitter 20% (120 bursts)
3. `jitter_40.pcap` — Uniform Jitter 40% (119 bursts)
4. `jitter_60.pcap` — Uniform Jitter 60% (120 bursts)
5. `jitter_80.pcap` — Uniform Jitter 80% (109 bursts)
6. `lognormal_nonstationary.pcap` — Heavy-tailed non-stationary Lognormal sleep (median drifting `1.2 s → 5.5 s`, `sigma = 1.15`, 69 bursts)

Containers and `c2-isolated-net` are automatically removed immediately after capture completes.

---

## Step-by-Step Reproduction Guide

### 1. Build Zeek + JA4+ Container & Generate Logs
```bash
mkdir -p pcaps logs_sliver_json logs_sliver_tsv logs_sliver_24h_json logs_sliver_24h_tsv logs_merlin_json logs_merlin_tsv

# Build Zeek 9.0.2 with official pure-script JA4+ package
docker build -f Dockerfile.zeek -t zeek-ja4 .

# Export JSON (for Python pipeline) and TSV (for RITA v5)
for pair in \
  "tunneled_c2_beaconing_1hr.pcapng:logs_sliver_json:logs_sliver_tsv" \
  "tunneled_c2_beaconing_24hr.pcapng:logs_sliver_24h_json:logs_sliver_24h_tsv" \
  "merlin_http2_d90_j3_1hr.pcapng:logs_merlin_json:logs_merlin_tsv"; do
  IFS=":" read -r pcap jdir tdir <<< "$pair"
  docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/$jdir:/logs" -w /logs \
    zeek-ja4 zeek -C -r "/pcaps/$pcap" local ja4-zeek-scripts LogAscii::use_json=T
  docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/$tdir:/logs" -w /logs \
    zeek-ja4 zeek -C -r "/pcaps/$pcap" local ja4-zeek-scripts
done
```

### 2. Run Baseline 1 — RITA v5 + ClickHouse (Docker)
```bash
git clone --depth 1 https://github.com/activecm/rita.git rita-repo
cat <<'EOF' > .env.rita
CLICKHOUSE_VERSION=26.8.38
RITA_VERSION=latest
CONFIG_DIR=/etc/rita
CONFIG_FILE=/config.hjson
DB_ADDRESS=clickhouse:9000
CLICKHOUSE_USERNAME=default
CLICKHOUSE_PASSWORD=
LOGGING_ENABLED=false
LOG_LEVEL=1
EOF

docker compose -f docker-compose.rita.yml --env-file .env.rita up -d --wait clickhouse

# Sliver 24h
docker compose -f docker-compose.rita.yml --env-file .env.rita run --rm -T \
  rita import --database=sliver_24h --logs=/tmp/zeek_logs
docker compose -f docker-compose.rita.yml --env-file .env.rita run --rm -T \
  rita view --stdout --limit=10000 sliver_24h > results_rita_24h.txt

# Merlin 1h
docker compose -f docker-compose.rita.yml --env-file .env.rita run --rm -T \
  -v "$PWD/logs_merlin_tsv:/tmp/zeek_logs:ro" \
  rita import --database=merlin_1h --logs=/tmp/zeek_logs
docker compose -f docker-compose.rita.yml --env-file .env.rita run --rm -T \
  rita view --stdout --limit=10000 merlin_1h > results_rita_merlin.txt

docker compose -f docker-compose.rita.yml stop
```

### 3. Run Baseline 2 — Suricata 8.0.9 (ET Open Default Rules)
```bash
mkdir -p suricata_rules logs_suricata_sliver logs_suricata_merlin

docker pull jasonish/suricata:latest
docker run --rm -v "$PWD/suricata_rules:/var/lib/suricata/rules" jasonish/suricata:latest suricata-update

docker run --rm -e PUID="$(id -u)" -e PGID="$(id -g)" \
  -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/suricata_rules:/var/lib/suricata/rules:ro" \
  -v "$PWD/logs_suricata_sliver:/logs" jasonish/suricata:latest \
  -k none -S /var/lib/suricata/rules/suricata.rules -l /logs -r /pcaps/tunneled_c2_beaconing_24hr.pcapng

docker run --rm -e PUID="$(id -u)" -e PGID="$(id -g)" \
  -v "$PWD/pcaps:/pcaps:ro" -v "$PWD/suricata_rules:/var/lib/suricata/rules:ro" \
  -v "$PWD/logs_suricata_merlin:/logs" jasonish/suricata:latest \
  -k none -S /var/lib/suricata/rules/suricata.rules -l /logs -r /pcaps/merlin_http2_d90_j3_1hr.pcapng
```

### 4. Create Python Virtual Environment & Execute Analysis Pipeline
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Exploratory intra-flow FFT & JA4+ comparison
.venv/bin/python3 scripts/explore_signals.py

# 2. Core Dual-Scale ECH-Resilient Detector & 10-seed Ablation Study
.venv/bin/python3 scripts/detector.py

# 3. Causal Early-Warning Detection Latency (T = 5..60 min)
.venv/bin/python3 scripts/eval_latency.py

# 4. uTLS Spoofing Stress-Test, 3-Model Comparison (IF/GMM/LOF), and Resource Profiling
.venv/bin/python3 scripts/eval_stress_and_models.py

# 5. Summarize Suricata ET Open alerts
.venv/bin/python3 scripts/parse_suricata.py

# 6. (Optional) Re-run isolated 5-minute Red-Team Jitter Lab & evaluate evasion boundary
bash lab_jitter/run_capture.sh
for s in jitter_00 jitter_20 jitter_40 jitter_60 jitter_80 lognormal_nonstationary; do
  mkdir -p "lab_jitter/logs_json/$s"
  docker run --rm -u "$(id -u):$(id -g)" \
    -v "$PWD/lab_jitter/pcaps:/pcaps:ro" -v "$PWD/lab_jitter/logs_json/$s:/logs" -w /logs \
    zeek-ja4 zeek -C -r "/pcaps/$s.pcap" local ja4-zeek-scripts LogAscii::use_json=T
done
.venv/bin/python3 scripts/eval_evasion_boundary.py

# 7. Regenerate all four 300 DPI IEEE figures
.venv/bin/python3 scripts/generate_figures.py
```

---

## Summary of Key Experimental Results

### 1. Detection Performance & Ablation Study (10 Seeds, Strict ECH Simulation)

| Dataset | Method / Configuration | C2 Rank (mean ± std) | Detect@Top1 | Detect@Top3 | FP (mean ± std) | Precision | Recall |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Sliver 24h** | Suricata `8.0.9` (ET Open, 53,854 rules) | N/A | 0% | 0% | 9 alerts (1 pair) | 0.0000 | **0.0** |
| **Sliver 24h** | RITA v5 (`Beacon >= 0.8`) | `18.00 ± 0.00` | 0% | 0% | `7.00 ± 0.00` | 0.0000 | **0.0** |
| **Sliver 24h** | RITA v5 (`Overall High Severity`) | `5.00 ± 0.00` | 0% | 0% | `7.00 ± 0.00` | 0.1250 | 1.0 |
| **Sliver 24h** | (b) Inter-flow Only (`G1`, Gated) | `6.60 ± 1.11` | 0% | 0% | `2.00 ± 0.00` | 0.0000 | **0.0** |
| **Sliver 24h** | (c) Dual-Scale Timing (`G1+G2`, Gated) | `1.30 ± 0.46` | 70% | 100% | `1.00 ± 0.00` | 0.5000 | **1.0** |
| **Sliver 24h** | **(d) Full Proposed (`G1+G2+G3 ECH`, Gated)** | **`1.20 ± 0.40`** | **80%** | **100%** | **`1.00 ± 0.00`** | **0.5000** | **1.0** |
| **Merlin 1h** | Suricata `8.0.9` (ET Open, 53,854 rules) | N/A | 0% | 0% | 3,270 alerts (48 pairs) | 0.0000 | **0.0** |
| **Merlin 1h** | RITA v5 (`Beacon >= 0.8`) | `1.00 ± 0.00` | 100% | 100% | `1.00 ± 0.00` | 0.5000 | 1.0 |
| **Merlin 1h** | RITA v5 (`Overall High Severity`) | `1.00 ± 0.00` | 0% | 0% | `0.00 ± 0.00` | 0.0000 | **0.0** |
| **Merlin 1h** | (b) Inter-flow Only (`G1`, Gated) | `1.00 ± 0.00` | 100% | 100% | `0.90 ± 0.30` | 0.5500 | 1.0 |
| **Merlin 1h** | (c) Dual-Scale Timing (`G1+G2`, Gated) | `1.00 ± 0.00` | 100% | 100% | `0.50 ± 0.50` | 0.7500 | 1.0 |
| **Merlin 1h** | **(d) Full Proposed (`G1+G2+G3 ECH`, Gated)** | **`1.00 ± 0.00`** | **100%** | **100%** | **`0.10 ± 0.30`** | **0.9500** | **1.0** |

### 2. Robustness, Latency, Model Choice & Efficiency Highlights

- **Early-Warning Detection Latency (`results_latency.csv`):** Sliver C2 achieves **Rank `#1` (`100%` of seeds)** at **`T = 5 minutes`** (`79` bursts, `FFT_Max_Amp = 339.59` vs. `15.83` for strongest benign TLS — a **21.45×** margin), **144× faster** than RITA v5's 12-hour Long-Connection High threshold.
- **uTLS Spoofing Resilience (`results_utls_spoofing.csv`):** Even when C2 perfectly mimics the most common benign browser `ja4_ech` (`ja4_ech_rarity`: `1.0000 → 0.0909` on Sliver, `1.0000 → 0.1111` on Merlin), the detector maintains **`Recall = 1.0` and `Detect@Top3 = 100%`** on both datasets (`Sliver`: Rank `1.50 ± 0.50`; `Merlin`: Rank `1.00 ± 0.00`, `FP = 0.00`).
- **Model Comparison (`results_models_comparison.csv`):** `IsolationForest` is the only unsupervised detector achieving `Recall = 1.0` across both datasets (`GaussianMixture`: `Recall = 0.70 / 0.90`; `LocalOutlierFactor`: `Recall = 1.00 / 0.00`).
- **Adversarial Evasion Boundary (`results_evasion_boundary.csv`):** Spectral FFT SNR drops sharply at **Uniform Jitter ≥ 40%** (`38.96` at 0% → `5.68` at 20% → `3.39` at 40% → `3.22–3.51` at 60–80%) and collapses under **Non-Stationary Lognormal** (`IBI_CV = 1.189`, `FFT_SNR = 2.90`, pushing Timing-Only out of Top-3 to Rank `3.70`), whereas `Full Proposed (G1+G2+G3 ECH)` retains **100% `Detect@Top3`** (`Rank 3.00`) under heavy 1h benign competition.
- **Resource Footprint (`results_profiling.csv`):** Processes 24h Sliver (`707,648` packets, `109.1 MB`) in **`8.47 s`** (**`83,507 pkt/s`**, **`37.33 MB` peak RAM** — `2.9×` faster than Suricata's `24.66 s`) and 1h Merlin (`109,937` packets, `82.4 MB`) in **`1.90 s`** (**`57,746 pkt/s`**, **`17.22 MB` peak RAM** — `11.3×` faster than Suricata's `21.56 s`).
