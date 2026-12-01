"""
Synthetic VPN Log Generator, v2
===============================
Author: Sai Vivek Rangaraju

Why v2 exists
-------------
v1's `high_frequency` anomaly set a short duration on a single session and
nothing else. The detector's matching rule fires above 10 sessions per user per
day, but a single session can never raise that count: measured over the whole v1
dataset, the maximum `sessions_per_day` was 9 and the labelled high-frequency
sessions themselves peaked at 8, with a median of 3. The rule was unsatisfiable
by construction, and the data did not contain the attack its labels named.

v2 emits high-frequency anomalies as BURSTS: one scripted-attack event becomes
many short sessions for the same user on the same calendar day, which is what
"high frequency" means. Everything else is unchanged from v1, so the two
datasets stay comparable for every other attack class.
"""
import os
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

from .generate_vpn_logs import (
    USERS, ANOMALY_USERS, generate_normal_session, generate_anomalous_session,
)

BURST_MIN, BURST_MAX = 12, 20   # sessions in one scripted burst


def generate_high_frequency_burst(user, base_date, rng):
    """One scripted attack: many short sessions, same user, same day."""
    n = int(rng.integers(BURST_MIN, BURST_MAX + 1))
    day_offset = int(rng.integers(0, 30))
    out = []
    for _ in range(n):
        s = generate_normal_session(user, base_date, rng)
        hour = int(rng.integers(0, 24))
        ts = base_date + timedelta(days=day_offset, hours=hour,
                                   minutes=int(rng.integers(0, 60)))
        s["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
        s["duration_sec"] = int(rng.uniform(60, 300))
        s["bytes_sent"] = int(rng.uniform(1_000, 50_000))
        s["bytes_recv"] = int(rng.uniform(1_000, 100_000))
        s["user"] = user
        s["is_anomaly"] = 1
        s["anomaly_type"] = "high_frequency"
        out.append(s)
    return out


def generate_dataset(n_normal=900, n_anomalies=100, output_dir="data", seed=42):
    """
    Same signature as v1. n_anomalies is a BUDGET of anomalous sessions, not a
    row count: high-frequency bursts spend several of that budget at once, so
    the realised total lands close to n_normal + n_anomalies but is not exact.
    """
    os.makedirs(output_dir, exist_ok=True)
    rng = np.random.default_rng(seed)
    random.seed(seed)
    base_date = datetime(2026, 1, 1)

    sessions = [generate_normal_session(random.choice(USERS), base_date, rng)
                for _ in range(n_normal)]

    singles = ["long_duration", "off_hours", "rapid_disconnect"]
    budget = n_anomalies
    # Quarter of the budget to bursts, matching v1's even split across 4 types.
    burst_budget = n_anomalies // 4
    spent = 0
    while spent < burst_budget:
        user = random.choice(ANOMALY_USERS + USERS[:3])
        burst = generate_high_frequency_burst(user, base_date, rng)
        sessions.extend(burst)
        spent += len(burst)
    budget -= spent

    for i in range(max(0, budget)):
        user = random.choice(ANOMALY_USERS + USERS[:3])
        sessions.append(
            generate_anomalous_session(user, base_date, rng, singles[i % len(singles)])
        )

    df = pd.DataFrame(sessions)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df.to_csv(f"{output_dir}/vpn_sessions_v2.csv", index=False)
    return df
