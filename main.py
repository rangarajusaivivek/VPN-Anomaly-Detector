"""
VPN Anomaly Detection — FUVCT Demo
====================================
End-to-end: generate logs → extract features → detect anomalies → export SIEM alerts

Author: Sai Vivek Rangaraju
Published: Computers and Security Journal (Elsevier) | Patent Awarded
"""

import os
import pandas as pd
from data.generate_vpn_logs import generate_dataset
from detector.anomaly_detector import VPNAnomalyDetector
from siem.siem_formatter import to_json_alerts, to_cef_alerts, to_csv_report


def main():
    print("\n" + "="*60)
    print("  VPN ANOMALY DETECTION — FUVCT")
    print("  Sai Vivek Rangaraju | Computers & Security (Elsevier)")
    print("="*60 + "\n")

    # Step 1: Generate / load data
    if not os.path.exists("data/vpn_sessions.csv"):
        print("[1] Generating synthetic VPN session logs...")
        df = generate_dataset(n_normal=900, n_anomalies=100, output_dir="data")
    else:
        df = pd.read_csv("data/vpn_sessions.csv")
        print(f"[1] Loaded {len(df)} sessions from data/vpn_sessions.csv")

    # Step 2: Split train/test (use first 70% for training baseline)
    split = int(len(df) * 0.7)
    train_df = df.iloc[:split].copy()
    test_df  = df.iloc[split:].copy()

    print(f"[2] Train: {len(train_df)} sessions | Test: {len(test_df)} sessions")
    print(f"    True anomalies in test: {test_df['is_anomaly'].sum()}")

    # Step 3: Train detector
    print("\n[3] Training anomaly detector (Isolation Forest + z-score)...")
    detector = VPNAnomalyDetector(contamination=0.05, zscore_threshold=3.0, risk_threshold=0.65)
    normal_train = train_df[train_df["is_anomaly"] == 0]
    detector.fit(normal_train)

    # Step 4: Score test sessions
    print("\n[4] Scoring test sessions...")
    scored = detector.score(test_df)
    alerts = detector.get_alerts(scored)

    print(f"\n{'='*55}")
    print(f"  DETECTION RESULTS")
    print(f"{'='*55}")
    print(f"  Sessions scored  : {len(scored)}")
    print(f"  Sessions flagged : {len(alerts)}")
    print(f"  Flag rate        : {len(alerts)/len(scored):.1%}")

    # Precision/recall vs ground truth
    if "is_anomaly" in scored.columns:
        from sklearn.metrics import precision_score, recall_score, f1_score
        p = precision_score(scored["is_anomaly"], scored["flagged"], zero_division=0)
        r = recall_score(scored["is_anomaly"], scored["flagged"], zero_division=0)
        f = f1_score(scored["is_anomaly"], scored["flagged"], zero_division=0)
        print(f"  Precision        : {p:.3f}")
        print(f"  Recall           : {r:.3f}")
        print(f"  F1-Score         : {f:.3f}")

    # Show top 5 alerts
    print(f"\n  TOP 5 FLAGGED SESSIONS:")
    print(f"  {'User':<28} {'Duration':>10} {'Risk':>8} {'Type':<20}")
    print(f"  {'-'*68}")
    for _, row in alerts.head(5).iterrows():
        dur = f"{int(row['duration_sec']):,}s"
        print(f"  {row['user']:<28} {dur:>10} {row['risk_score']:>7.3f}  {row.get('anomaly_type','unknown'):<20}")

    # Step 5: Export SIEM alerts
    os.makedirs("alerts", exist_ok=True)
    print(f"\n[5] Exporting SIEM alerts...")
    to_json_alerts(alerts, "alerts/vpn_alerts.json")
    to_cef_alerts(alerts,  "alerts/vpn_alerts.cef")
    to_csv_report(alerts,  "alerts/vpn_alerts_report.csv")

    print(f"\n[✓] Done. Check alerts/ directory for SIEM-ready outputs.\n")


if __name__ == "__main__":
    main()
