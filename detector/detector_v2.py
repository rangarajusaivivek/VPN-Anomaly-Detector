"""
VPN anomaly detector, v2
========================
Author: Sai Vivek Rangaraju

Why v2 exists
-------------
v1 combined three signals as a fixed weighted sum:

    risk = 0.50*isolation_forest + 0.30*duration_zscore + 0.20*rule_boost

`rule_boost` tops out at 0.70, so after its 0.20 weight the rule layer can add
at most 0.14 to a session's risk. Against the shipped alert threshold of 0.65,
that means no detection rule can raise an alert on its own. Measured effect, on
synthetic data over 5 seeds at the shipped threshold: long-duration sessions
were caught 50% of the time and off-hours, rapid-disconnect and high-frequency
sessions were caught 0% of the time. Three of the four rules were decorative.

What v2 changes
---------------
Rules become first-class detections with their own calibrated confidence, and
the final score takes the strongest signal rather than an average:

    risk = max(behavioural_blend, best_rule_confidence)

A rule hit therefore alerts regardless of what the unsupervised model thinks,
which is how a rule is supposed to behave. The behavioural blend is kept for
sessions no rule describes.
"""
import numpy as np
import pandas as pd
from .anomaly_detector import extract_features, VPNAnomalyDetector

# Confidence per rule: how strongly this pattern alone justifies an alert.
RULES = [
    ("off_hours",        lambda f: f["is_off_hours"].fillna(0).astype(bool).values,          0.70),
    ("rapid_disconnect", lambda f: (f["duration_sec"] < 30).values,                          0.75),
    ("long_duration",    lambda f: (f["duration_sec"] > 28800).values,                       0.80),
    ("high_frequency",   lambda f: (f["sessions_per_day"] > 10).fillna(False).values
                                   if hasattr(f["sessions_per_day"], "fillna")
                                   else (f["sessions_per_day"] > 10).values,                 0.65),
]


class VPNDetectorV2(VPNAnomalyDetector):
    def score(self, df: pd.DataFrame) -> pd.DataFrame:
        if not self.fitted:
            raise RuntimeError("Call .fit() before .score()")

        f, _ = extract_features(df)
        X = self.scaler.transform(f[self.feature_cols].fillna(0).values)

        raw = self.model.decision_function(X)
        if_risk = 1 - (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
        z_risk = np.clip(np.abs(f["duration_zscore"].fillna(0).values) / 6.0, 0, 1)
        behavioural = np.clip(0.625 * if_risk + 0.375 * z_risk, 0, 1)

        rule_conf = np.zeros(len(f))
        hit_name = np.array([""] * len(f), dtype=object)
        for name, pred, conf in RULES:
            hit = np.asarray(pred(f), dtype=bool)
            better = hit & (conf > rule_conf)
            rule_conf[better] = conf
            hit_name[better] = name

        risk = np.maximum(behavioural, rule_conf)

        out = df.copy().reset_index(drop=True)
        out["risk_score"] = np.round(risk, 4)
        out["behavioural_score"] = np.round(behavioural, 4)
        out["rule_hit"] = hit_name
        out["flagged"] = (risk >= self.risk_threshold).astype(int)
        out["duration_zscore"] = f["duration_zscore"].values.round(2)
        return out
