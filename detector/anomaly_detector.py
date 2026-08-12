"""
VPN Session Anomaly Detector
==============================
Hybrid detection: Isolation Forest (global) + per-user z-score + rule engine.
Outputs risk scores [0.0–1.0] and flags sessions above threshold.

Author: Sai Vivek Rangaraju | Computers and Security Journal (Elsevier)
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from scipy import stats
from typing import Optional
import warnings
warnings.filterwarnings("ignore")


# ─── Feature Engineering ────────────────────────────────────────────

def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Extract behavioral features from raw VPN session logs.
    Returns feature DataFrame aligned with input df index.
    """
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour_of_day"]    = df["timestamp"].dt.hour
    df["day_of_week"]    = df["timestamp"].dt.dayofweek
    df["is_off_hours"]   = ((df["hour_of_day"] < 6) | (df["hour_of_day"] > 22)).astype(int)
    df["is_weekend"]     = (df["day_of_week"] >= 5).astype(int)
    df["date"]           = df["timestamp"].dt.date

    # Per-user statistics
    user_stats = df.groupby("user")["duration_sec"].agg(["mean", "std"]).reset_index()
    user_stats.columns = ["user", "user_mean_dur", "user_std_dur"]
    user_stats["user_std_dur"] = user_stats["user_std_dur"].fillna(1.0).clip(lower=1.0)
    df = df.merge(user_stats, on="user", how="left")

    # Per-user per-day session count
    daily_count = df.groupby(["user", "date"]).size().reset_index(name="sessions_per_day")
    df = df.merge(daily_count, on=["user", "date"], how="left")

    # Z-score of session duration vs user baseline
    df["duration_zscore"] = (df["duration_sec"] - df["user_mean_dur"]) / df["user_std_dur"]

    # Bytes ratio (high send:recv ratio can indicate exfiltration)
    df["bytes_ratio"] = df["bytes_sent"] / (df["bytes_recv"] + 1)

    feature_cols = [
        "duration_sec", "hour_of_day", "day_of_week",
        "is_off_hours", "is_weekend", "sessions_per_day",
        "duration_zscore", "bytes_ratio",
    ]
    return df, feature_cols


# ─── Anomaly Detector ───────────────────────────────────────────────

class VPNAnomalyDetector:
    """
    Hybrid VPN session anomaly detector.

    Combines:
      1. Isolation Forest — unsupervised global anomaly scoring
      2. Z-score threshold — per-user behavioral deviation
      3. Rule engine      — domain-specific hard rules
    """

    def __init__(self, contamination: float = 0.05,
                 zscore_threshold: float = 3.0,
                 risk_threshold: float = 0.65):
        self.contamination    = contamination
        self.zscore_threshold = zscore_threshold
        self.risk_threshold   = risk_threshold
        self.model            = IsolationForest(contamination=contamination,
                                                random_state=42, n_estimators=100)
        self.scaler           = StandardScaler()
        self.feature_cols: Optional[list] = None
        self.fitted           = False

    def fit(self, df: pd.DataFrame):
        """Train on baseline (assumed normal) VPN sessions."""
        df_feat, self.feature_cols = extract_features(df)
        X = df_feat[self.feature_cols].fillna(0).values
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self.fitted = True
        print(f"[+] Detector trained on {len(df)} baseline sessions")

    def score(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Score sessions and return DataFrame with risk scores + flags.
        risk_score: 0.0 (benign) to 1.0 (highly suspicious)
        """
        if not self.fitted:
            raise RuntimeError("Call .fit() before .score()")

        df_feat, _ = extract_features(df)
        X = df_feat[self.feature_cols].fillna(0).values
        X_scaled = self.scaler.transform(X)

        # Isolation Forest: convert [-1,+1] → [0,1] risk score
        raw_scores = self.model.decision_function(X_scaled)
        if_risk = 1 - (raw_scores - raw_scores.min()) / (raw_scores.max() - raw_scores.min() + 1e-9)

        # Z-score risk contribution
        zscore_risk = np.clip(np.abs(df_feat["duration_zscore"].fillna(0).values) / 6.0, 0, 1)

        # Rule-based boosts
        rule_boost = np.zeros(len(df_feat))
        rule_boost += 0.20 * df_feat["is_off_hours"].fillna(0).values
        rule_boost += 0.15 * (df_feat["duration_sec"] < 30).astype(float).values
        rule_boost += 0.25 * (df_feat["duration_sec"] > 28800).astype(float).values
        rule_boost += 0.10 * (df_feat["sessions_per_day"] > 10).astype(float).values

        # Combined risk score
        risk_score = np.clip(0.50 * if_risk + 0.30 * zscore_risk + 0.20 * rule_boost, 0, 1)

        result = df.copy().reset_index(drop=True)
        result["risk_score"]     = np.round(risk_score, 4)
        result["flagged"]        = (risk_score >= self.risk_threshold).astype(int)
        result["duration_zscore"] = df_feat["duration_zscore"].values.round(2)

        return result

    def get_alerts(self, scored_df: pd.DataFrame) -> pd.DataFrame:
        """Return only flagged (high-risk) sessions sorted by risk score."""
        return scored_df[scored_df["flagged"] == 1].sort_values("risk_score", ascending=False)
