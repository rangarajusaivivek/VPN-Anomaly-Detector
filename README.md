# VPN Anomaly Detection — FUVCT

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![Published](https://img.shields.io/badge/Published-Computers%20%26%20Security%20Journal%20(Elsevier)-red.svg)](https://www.sciencedirect.com/journal/computers-and-security)
[![Patent](https://img.shields.io/badge/Patent-Awarded-orange.svg)]()

> **Flagging Users Based on VPN Connection Time (FUVCT)**  
> Published in **Computers and Security Journal (Elsevier)** — Peer-Reviewed  
> Author: Sai Vivek Rangaraju | Patent Awarded

## Overview

FUVCT (Flagging Users based on VPN Connection Time) is a security system that detects and flags suspicious VPN usage by analyzing session-duration anomalies using machine learning.

**Key Insight:** Malicious actors (data exfiltration, insider threats, compromised credentials) exhibit statistically distinct VPN session patterns compared to legitimate users. FUVCT captures these behavioral signatures without requiring packet inspection.

---

## How It Works

```
VPN Session Logs  →  Feature Extraction  →  Anomaly Detection  →  Alert / Flag
     (raw)              (duration, time,         (Isolation            (SIEM
                         frequency, etc.)         Forest + z-score)    Integration)
```

**Features extracted per session:**
- Session duration (seconds)
- Hour of day (behavioral context)
- Day of week
- Sessions per user per day
- Duration z-score vs. user baseline
- Deviation from user's typical session length

---

## Repository Structure

```
vpn-anomaly-detector/
├── data/
│   └── generate_vpn_logs.py      # Synthetic VPN log generator (labelled anomalies)
├── detector/
│   └── anomaly_detector.py       # Feature extraction, Isolation Forest + z-score + rule engine
├── siem/
│   └── siem_formatter.py         # Format alerts as JSON / CEF / CSV for Splunk/SIEM
├── requirements.txt
└── main.py                       # End-to-end demo
```

`python main.py` writes `data/vpn_sessions.csv` and the `alerts/` directory at run time (both git-ignored).

---

## Quick Start

```bash
git clone https://github.com/rangarajusaivivek/VPN-Anomaly-Detector
cd VPN-Anomaly-Detector
pip install -r requirements.txt
python main.py
```

**Output of `python main.py`** (seed 42, run 29 Nov 2026):
```
[+] Generated 1000 sessions: 900 normal, 100 anomalies
[2] Train: 700 sessions | Test: 300 sessions
    True anomalies in test: 30
[+] Detector trained on 630 baseline sessions

  Sessions scored  : 300
  Sessions flagged : 2
  Flag rate        : 0.7%
  Precision        : 1.000
  Recall           : 0.067
  F1-Score         : 0.125

  charlie@corp.com    48,838s   0.819  long_duration
  bob@corp.com        30,754s   0.763  long_duration
```
At the default `risk_threshold=0.65` the demo is precise but misses most labelled
anomalies (2 of 30 caught, both long sessions). Off-hours, rapid-disconnect and
high-frequency sessions score below the threshold.

---

## Detection Methodology

| Method | Use Case | Threshold |
|---|---|---|
| **Isolation Forest** | Global outlier detection | contamination=0.05 |
| **Z-score per user** | Per-user behavioral deviation | \|z\| > 3.0 |
| **Off-hours rule** | Session starts before 06:00 or after 22:00 | +0.20 risk |
| **Rapid disconnect rule** | Session < 30 s (credential probe) | +0.15 risk |
| **Long session rule** | Session > 8 h (28,800 s) | +0.25 risk |
| **Session burst rule** | > 10 sessions per user per day | +0.10 risk |

Final risk = 0.50 × Isolation Forest + 0.30 × z-score + 0.20 × rule boosts; flagged at ≥ 0.65.

The four hard rules are published as standalone Sigma detections in
[detection-as-code/rules/vpn](https://github.com/rangarajusaivivek/detection-as-code/tree/main/rules/vpn).

---

## Technologies

`Python` `scikit-learn` `pandas` `NumPy` `Splunk CEF` `JSON`
