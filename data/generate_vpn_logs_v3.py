"""
Synthetic VPN Log Generator, v3
===============================
Author: Sai Vivek Rangaraju (v3 rework: Phase-1 code worker, Dec 2026)

One change vs v2, and the reason for it
----------------------------------------
Rapid-disconnect sessions were drawn uniformly from 5 to 45 seconds while the
rule (in-code and Sigma) fires below 30 seconds, so about a third of the
sessions LABELLED rapid-disconnect could not trip their own rule. That is the
same class of defect as the v1 high-frequency bug (a label naming an attack the
data does not contain), which was fixed by changing the generator, not the
rule. Widening the rule to <45s would contradict the published Sigma rule
(duration_sec < 30, boundary-tested in CI), so the generator is fixed instead:
rapid-disconnect durations are now drawn uniformly from 5 to 29 seconds.

Everything else is identical to v2 (same bursts, same normal traffic, same
other attack classes), so v2-generator and v3-generator results stay directly
comparable and the effect of this one fix is isolated. Both generators are
reported side by side in benchmark_v3.py; nothing is hidden.
"""
import os
import random
from datetime import datetime

import numpy as np
import pandas as pd

from .generate_vpn_logs import USERS, ANOMALY_USERS, generate_normal_session
from .generate_vpn_logs_v2 import generate_high_frequency_burst


def generate_anomalous_session_v3(user, base_date, rng, anomaly_type):
    """As v1's generate_anomalous_session, except rapid_disconnect draws
    5-29s so every labelled session can trip its own <30s rule."""
    from .generate_vpn_logs import generate_anomalous_session as gen_v1_anom
    session = gen_v1_anom(user, base_date, rng, anomaly_type)
    if anomaly_type == "rapid_disconnect":
        session["duration_sec"] = int(rng.uniform(5, 29))
        session["bytes_sent"] = int(rng.uniform(0, 1000))
        session["bytes_recv"] = int(rng.uniform(0, 5000))
    return session


def generate_dataset(n_normal=900, n_anomalies=100, output_dir="data", seed=42):
    """Same signature and burst logic as v2; only the rapid-disconnect
    durations change (5-29s instead of 5-45s)."""
    os.makedirs(output_dir, exist_ok=True)
    rng = np.random.default_rng(seed)
    random.seed(seed)
    base_date = datetime(2026, 1, 1)

    sessions = [generate_normal_session(random.choice(USERS), base_date, rng)
                for _ in range(n_normal)]

    singles = ["long_duration", "off_hours", "rapid_disconnect"]
    budget = n_anomalies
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
            generate_anomalous_session_v3(user, base_date, rng, singles[i % len(singles)])
        )

    df = pd.DataFrame(sessions)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df.to_csv(f"{output_dir}/vpn_sessions_v3.csv", index=False)
    return df
