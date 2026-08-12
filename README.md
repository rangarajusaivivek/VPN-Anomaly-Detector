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
│   ├── generate_vpn_logs.py      # Synthetic VPN log generator
│   └── sample_logs.csv           # 500-row sample dataset
├── detector/
│   ├── feature_extractor.py      # Session feature engineering
│   ├── anomaly_detector.py       # Isolation Forest + z-score model
│   └── alert_engine.py           # Risk scoring and flagging logic
├── siem/
│   └── siem_formatter.py         # Format alerts as CEF/JSON for Splunk/SIEM
├── tests/
│   └── test_detector.py          # Unit tests
├── requirements.txt
└── main.py                       # End-to-end demo
```

---

## Quick Start

```bash
git clone https://github.com/rangarajusaivivek/VPN-Anomaly-Detector
cd VPN-Anomaly-Detector
pip install -r requirements.txt
python main.py
```

**Sample output:**
```
[*] Loaded 1000 VPN sessions for 50 users
[*] Training anomaly detection model...
[+] Model trained on 800 baseline sessions

FLAGGED SESSIONS (High Risk):
  User: jdoe@company.com  |  Duration: 14,400s  |  Risk: 0.94  |  Reason: 8.2σ above baseline
  User: asmith@company.com  |  Duration: 43s    |  Risk: 0.87  |  Reason: Unusual off-hours + rapid disconnect

[+] 23 sessions flagged out of 1000 (2.3% flag rate)
[+] SIEM alert JSON exported to: alerts/vpn_alerts_20260811.json
```

---

## Detection Methodology

| Method | Use Case | Threshold |
|---|---|---|
| **Isolation Forest** | Global outlier detection | contamination=0.05 |
| **Z-score per user** | Per-user behavioral deviation | \|z\| > 3.0 |
| **Time-based rules** | Off-hours access (midnight–5am) | configurable |
| **Rapid connect/disconnect** | Session < 30s (credential probe) | configurable |

---

## Technologies

`Python` `scikit-learn` `pandas` `NumPy` `Splunk CEF` `JSON`
