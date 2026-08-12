"""
SIEM Alert Formatter
=====================
Formats VPN anomaly alerts as:
  - JSON (generic SIEM / REST API)
  - CEF (ArcSight, Splunk, QRadar)
  - CSV summary report

Author: Sai Vivek Rangaraju | Computers and Security Journal (Elsevier)
"""

import json
import csv
import os
from datetime import datetime
import pandas as pd


def to_json_alerts(alerts_df: pd.DataFrame, output_path: str) -> str:
    """Export alerts as structured JSON for SIEM ingestion."""
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    records = []
    for _, row in alerts_df.iterrows():
        records.append({
            "alert_id":       f"VPN-{abs(hash(str(row['timestamp']) + row['user'])) % 100000:05d}",
            "generated_at":   datetime.now().isoformat(),
            "severity":       _risk_to_severity(row["risk_score"]),
            "user":           row["user"],
            "timestamp":      str(row["timestamp"]),
            "src_ip":         row.get("src_ip", "unknown"),
            "duration_sec":   int(row["duration_sec"]),
            "risk_score":     float(row["risk_score"]),
            "zscore":         float(row.get("duration_zscore", 0)),
            "anomaly_type":   row.get("anomaly_type", "unknown"),
            "description":    _build_description(row),
            "mitre_tactic":   _map_to_mitre(row),
            "recommended_action": "Investigate user session. Consider blocking if confirmed malicious.",
        })

    with open(output_path, "w") as f:
        json.dump({"alerts": records, "total": len(records),
                   "generated": datetime.now().isoformat()}, f, indent=2)
    print(f"[+] JSON alerts: {output_path}  ({len(records)} alerts)")
    return output_path


def to_cef_alerts(alerts_df: pd.DataFrame, output_path: str) -> str:
    """
    Export alerts in Common Event Format (CEF) for Splunk/ArcSight.
    CEF format: CEF:Version|Device Vendor|Device Product|Device Version|SignatureID|Name|Severity|Extension
    """
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    lines = []
    for _, row in alerts_df.iterrows():
        severity = int(row["risk_score"] * 10)
        ext = (
            f"suser={row['user']} "
            f"src={row.get('src_ip','0.0.0.0')} "
            f"durationSeconds={int(row['duration_sec'])} "
            f"riskScore={row['risk_score']:.4f} "
            f"zScore={row.get('duration_zscore', 0):.2f} "
            f"rt={str(row['timestamp'])}"
        )
        cef_line = (
            f"CEF:0|FUVCT|VPNAnomalyDetector|1.0|"
            f"VPN_ANOMALY|Suspicious VPN Session Detected|"
            f"{severity}|{ext}"
        )
        lines.append(cef_line)

    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    print(f"[+] CEF alerts:  {output_path}  ({len(lines)} events)")
    return output_path


def to_csv_report(alerts_df: pd.DataFrame, output_path: str) -> str:
    """Export alerts as CSV summary report."""
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    report_cols = ["timestamp", "user", "src_ip", "duration_sec",
                   "risk_score", "duration_zscore", "anomaly_type"]
    available = [c for c in report_cols if c in alerts_df.columns]
    alerts_df[available].to_csv(output_path, index=False)
    print(f"[+] CSV report:  {output_path}  ({len(alerts_df)} rows)")
    return output_path


# ─── Helpers ────────────────────────────────────────────────────────

def _risk_to_severity(risk_score: float) -> str:
    if risk_score >= 0.90: return "CRITICAL"
    if risk_score >= 0.75: return "HIGH"
    if risk_score >= 0.65: return "MEDIUM"
    return "LOW"


def _build_description(row) -> str:
    reasons = []
    if row.get("duration_sec", 0) > 28800:
        reasons.append(f"Extremely long session ({row['duration_sec']/3600:.1f}h)")
    if row.get("duration_sec", 0) < 30:
        reasons.append("Rapid connect/disconnect (possible credential probe)")
    if abs(row.get("duration_zscore", 0)) > 3:
        reasons.append(f"Duration {row.get('duration_zscore',0):.1f}σ above user baseline")
    if row.get("anomaly_type") == "off_hours":
        reasons.append("Off-hours access (midnight–4am)")
    return "; ".join(reasons) if reasons else "Anomalous session pattern detected by Isolation Forest"


def _map_to_mitre(row) -> str:
    """Map anomaly type to MITRE ATT&CK tactic."""
    atype = row.get("anomaly_type", "")
    mapping = {
        "long_duration":      "TA0010 — Exfiltration",
        "off_hours":          "TA0001 — Initial Access (Credential Compromise)",
        "rapid_disconnect":   "TA0007 — Discovery (Credential Probing)",
        "high_frequency":     "TA0006 — Credential Access",
    }
    return mapping.get(atype, "TA0005 — Defense Evasion")
