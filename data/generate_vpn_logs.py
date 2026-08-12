"""
Synthetic VPN Log Generator
=============================
Generates realistic VPN session logs with embedded anomalies for testing.

Normal users: sessions 600–7200s, business hours, consistent patterns
Anomalous sessions: extreme duration, off-hours, rapid disconnect

Author: Sai Vivek Rangaraju | Computers and Security Journal (Elsevier)
"""

import numpy as np
import pandas as pd
from datetime import datetime, timedelta
import random
import os


USERS = [
    "alice@corp.com", "bob@corp.com", "charlie@corp.com",
    "diana@corp.com", "eve@corp.com", "frank@corp.com",
    "grace@corp.com", "henry@corp.com", "iris@corp.com",
    "jack@corp.com",
]

ANOMALY_USERS = ["mallory@corp.com", "oscar@corp.com"]  # Known bad actors in dataset


def generate_normal_session(user: str, base_date: datetime, rng) -> dict:
    """Generate a normal business-hours VPN session."""
    # Business hours: 8am–7pm weekdays
    hour = int(rng.normal(13, 2))
    hour = max(8, min(19, hour))
    day_offset = rng.integers(0, 30)
    ts = base_date + timedelta(days=int(day_offset), hours=hour,
                                minutes=int(rng.integers(0, 60)))
    # Normal duration: 30 min to 4 hours
    duration = int(rng.normal(3600, 1200))
    duration = max(300, min(14400, duration))
    return {
        "timestamp":       ts.strftime("%Y-%m-%d %H:%M:%S"),
        "user":            user,
        "src_ip":          f"192.168.{rng.integers(1,10)}.{rng.integers(1,254)}",
        "dst_ip":          f"10.0.{rng.integers(1,5)}.{rng.integers(1,50)}",
        "duration_sec":    duration,
        "bytes_sent":      int(rng.normal(5_000_000, 2_000_000)),
        "bytes_recv":      int(rng.normal(20_000_000, 8_000_000)),
        "protocol":        "UDP",
        "is_anomaly":      0,
        "anomaly_type":    "normal",
    }


def generate_anomalous_session(user: str, base_date: datetime, rng, anomaly_type: str) -> dict:
    """Generate an anomalous VPN session of the specified type."""
    session = generate_normal_session(user, base_date, rng)
    session["user"] = user
    session["is_anomaly"] = 1

    if anomaly_type == "long_duration":
        # Exfiltration: session runs for 8–16 hours
        session["duration_sec"] = int(rng.uniform(28800, 57600))
        session["bytes_sent"] = int(rng.uniform(500_000_000, 2_000_000_000))
        session["anomaly_type"] = "long_duration"

    elif anomaly_type == "off_hours":
        # Credential compromise: midnight–4am login
        hour = int(rng.uniform(0, 4))
        ts = datetime.strptime(session["timestamp"], "%Y-%m-%d %H:%M:%S")
        ts = ts.replace(hour=hour, minute=int(rng.integers(0, 60)))
        session["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
        session["anomaly_type"] = "off_hours"

    elif anomaly_type == "rapid_disconnect":
        # Credential probe: connects and immediately disconnects
        session["duration_sec"] = int(rng.uniform(5, 45))
        session["bytes_sent"] = int(rng.uniform(0, 1000))
        session["bytes_recv"] = int(rng.uniform(0, 5000))
        session["anomaly_type"] = "rapid_disconnect"

    elif anomaly_type == "high_frequency":
        # Scripted attack: many short sessions
        session["duration_sec"] = int(rng.uniform(60, 300))
        session["anomaly_type"] = "high_frequency"

    return session


def generate_dataset(n_normal: int = 900, n_anomalies: int = 100,
                     output_dir: str = "data", seed: int = 42) -> pd.DataFrame:
    """Generate complete VPN log dataset with labeled anomalies."""
    os.makedirs(output_dir, exist_ok=True)
    rng = np.random.default_rng(seed)
    random.seed(seed)

    base_date = datetime(2026, 1, 1)
    sessions = []

    # Generate normal sessions
    for _ in range(n_normal):
        user = random.choice(USERS)
        sessions.append(generate_normal_session(user, base_date, rng))

    # Generate anomalous sessions
    anomaly_types = ["long_duration", "off_hours", "rapid_disconnect", "high_frequency"]
    for i in range(n_anomalies):
        user = random.choice(ANOMALY_USERS + USERS[:3])  # Mix of known + compromised normal users
        atype = anomaly_types[i % len(anomaly_types)]
        sessions.append(generate_anomalous_session(user, base_date, rng, atype))

    df = pd.DataFrame(sessions)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Save
    df.to_csv(f"{output_dir}/vpn_sessions.csv", index=False)
    sample = df.head(500)
    sample.to_csv(f"{output_dir}/sample_logs.csv", index=False)

    print(f"[+] Generated {len(df)} sessions: {n_normal} normal, {n_anomalies} anomalies")
    print(f"[+] Saved to {output_dir}/vpn_sessions.csv")
    print(f"    Anomaly breakdown:\n{df[df.is_anomaly==1]['anomaly_type'].value_counts().to_string()}")

    return df


if __name__ == "__main__":
    df = generate_dataset(n_normal=900, n_anomalies=100)
    print(f"\nSample session:\n{df.iloc[0]}")
