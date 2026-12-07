"""
VPN anomaly detector, v3
========================
Author: Sai Vivek Rangaraju (v3 rework: Phase-1 code worker, Dec 2026)

What v3 changes vs v2, and why
------------------------------
1. The rules ARE the published Sigma rules. v2 hard-coded four predicates that
   only approximated the Sigma files in detection-as-code (off-hours window and
   long-session volume condition differed). v3 loads the rule YAML files
   themselves (rules/vpn/*.yml) and evaluates them, so the detector and the
   published rules are one tested artefact. The supported Sigma subset is
   exactly the subset the detection-as-code CI harness implements (field
   equality, value lists, |lt/|lte/|gt/|gte modifiers, event_count
   correlations with group-by user, 1d timespan, one count operator); anything
   outside it raises instead of silently passing.

   Rule semantics after alignment (from the YAML, not from v2):
   - off_hours: session started at hour 00-03 (v2 used <06:00 or >22:00).
   - rapid_disconnect: duration_sec < 30 (unchanged).
   - long_session_exfil: duration_sec >= 28800 AND bytes_sent >= 500_000_000
     (v2 fired on duration > 28800 alone).
   - session_burst: > 10 session starts for one account in a day (unchanged
     threshold; now a real correlation count, see 3).

   Rule confidences are carried over from v2 unchanged (0.70 / 0.75 / 0.80 /
   0.65). They were NOT recalibrated here, so any metric change is attributable
   to the alignment and the fixes below, not to new confidence values.

2. Batch-independent scoring. v1/v2 normalised the Isolation Forest decision
   function with a min-max over the SCORED batch, so a session's risk depended
   on what else happened to be in the batch, and computed per-user duration
   statistics on the scored batch too (contaminating the baseline with the very
   anomalies being scored). v3 records the IF decision range and the per-user
   duration mean/std from the TRAINING normals at fit time and applies them at
   score time. A session's score now depends only on the fitted model and the
   session itself (plus the day-count in 3).

3. sessions_per_day is a property of the day, not of the scored batch. v1/v2
   counted sessions per user per day inside the scored dataframe only, so the
   same session scored differently depending on the train/test split (a random
   70/30 split measurably changed v2's precision/recall because bursts were
   split across the boundary). The Sigma burst rule is a correlation over the
   day's events in the SIEM, i.e. over the full day's logs. v3 therefore takes
   an optional reference_df (the full log corpus) and counts sessions per
   user per day from it. The benchmark passes the full generated dataset.
   Counting uses session rows only, never labels.

4. The alert threshold applies to the behavioural blend only. A rule hit IS an
   alert by construction (that is what "rules are first-class detections"
   means), so flagging is `rule_hit OR behavioural >= threshold`. At the
   default threshold 0.65 this is identical to v2's `risk >= threshold`,
   because every rule confidence is >= 0.65; it only differs for calibrated
   thresholds above 0.65, where v2 would have silently disabled rules.

5. Threshold calibration uses training data only. benchmark_v3.py fits on 80%
   of the training split, sweeps the threshold on the remaining 20%
   (calibration slice), picks the max-F1 threshold, then refits on the full
   training split and evaluates on the untouched test split. The test set is
   never used to choose a threshold. The fixed-0.65 variant is reported
   alongside so the calibration effect is visible.

What v3 deliberately does NOT change
------------------------------------
- The generator's normal traffic and the other three attack classes are
  untouched. The rapid-disconnect generator fix (durations 5-45s -> 5-29s, so
  the label matches the <30s rule) lives in data/generate_vpn_logs_v3.py and
  is evaluated as a separate configuration, with the v2 generator reported
  alongside. Nothing is tuned on the test set.

All results are synthetic-lab only. Nothing here is a claim about real VPN
traffic.
"""
import os
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from .anomaly_detector import VPNAnomalyDetector

# Rule confidence, carried over from v2 unchanged (see module docstring).
RULE_CONFIDENCE = {
    "vpn_offhours_session": 0.70,
    "vpn_rapid_disconnect": 0.75,
    "vpn_long_session_exfil": 0.80,
    "vpn_session_burst": 0.65,
}

# The detector's session rows conflate a session's start and end events: one
# row carries the start hour, the end duration and the bytes sent. The Sigma
# rules select on event_type session_start / session_end; on this schema both
# events exist for every session, so the event_type selection is vacuous and
# the remaining predicates decide. This mapping is stated, not hidden.
_COUNT_OPS = {
    "gt": lambda n, t: n > t,
    "gte": lambda n, t: n >= t,
    "lt": lambda n, t: n < t,
    "lte": lambda n, t: n <= t,
    "eq": lambda n, t: n == t,
    "neq": lambda n, t: n != t,
}


def _match_field(event, key, expected):
    """One Sigma field test. Same supported subset as the CI harness."""
    if "|" in key:
        field, mod = key.split("|", 1)
    else:
        field, mod = key, None
    actual = event.get(field)
    if actual is None:
        return False
    if mod == "lt":
        return actual < expected
    if mod == "lte":
        return actual <= expected
    if mod == "gt":
        return actual > expected
    if mod == "gte":
        return actual >= expected
    if mod is not None:
        raise ValueError(f"unsupported Sigma modifier: |{mod}")
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def _evaluate(event, detection):
    cond = detection["condition"]
    names = [t for t in cond.replace("(", " ").replace(")", " ").split()
             if t not in ("and", "or", "not")]
    expr = cond
    for name in names:
        block = detection[name]
        expr = expr.replace(
            name, str(all(_match_field(event, k, v) for k, v in block.items())))
    return eval(expr, {"__builtins__": {}}, {"True": True, "False": False})


def _strip_event_type(detection):
    """Session rows carry both a start and an end event, so the Sigma
    event_type selection is vacuous on this schema: drop it from every named
    block and let the remaining predicates decide. The full rule (with
    event_type) is still what the CI harness tests against event logs."""
    out = {"condition": detection["condition"]}
    for name, block in detection.items():
        if name == "condition":
            continue
        out[name] = {k: v for k, v in block.items() if k != "event_type"}
    return out


def load_sigma_rules(rules_dir):
    """Load the published Sigma rules.

    Returns (per_event, correlations): per_event maps rule file stem -> rule
    dict for single-event rules; correlations is a list of correlation dicts
    with their base rule resolved. Raises on anything outside the supported
    subset instead of silently skipping it.
    """
    rules_dir = Path(rules_dir)
    per_event, correlations, by_name = {}, [], {}
    for path in sorted(rules_dir.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not doc:
                continue
            if "correlation" in doc:
                doc["_file_stem"] = path.stem
                correlations.append(doc)
            else:
                key = doc.get("name") or path.stem
                doc["_session_detection"] = _strip_event_type(doc["detection"])
                per_event[key] = doc
                by_name[key] = doc
    for corr in correlations:
        c = corr["correlation"]
        if c["type"] != "event_count":
            raise ValueError(f"unsupported correlation type: {c['type']}")
        if c.get("timespan") != "1d":
            raise ValueError(f"unsupported correlation timespan: {c.get('timespan')}")
        if c.get("group-by") != ["user"]:
            raise ValueError(f"unsupported correlation group-by: {c.get('group-by')}")
        if not isinstance(c.get("condition"), dict) or len(c["condition"]) != 1:
            raise ValueError(f"unsupported correlation condition: {c.get('condition')!r}")
        (op, threshold), = c["condition"].items()
        if op not in _COUNT_OPS:
            raise ValueError(f"unsupported correlation operator: {op}")
        corr["_base"] = [by_name[n] for n in c["rules"]]
        for b in corr["_base"]:
            b["_session_detection"] = _strip_event_type(b["detection"])
        corr["_op"] = op
        corr["_threshold"] = threshold
    return per_event, correlations


def _row_event(row):
    """A session row as a Sigma event (both its start and end exist)."""
    return {
        "event_type": "session_start",  # see module docstring: both exist
        "hour": int(row["hour_of_day"]),
        "duration_sec": float(row["duration_sec"]),
        "bytes_sent": float(row["bytes_sent"]),
        "user": row["user"],
    }


class VPNDetectorV3(VPNAnomalyDetector):
    """v3: Sigma rules loaded from YAML + fit-time calibrated scoring."""

    def __init__(self, rules_dir=None, contamination=0.05,
                 zscore_threshold=3.0, risk_threshold=0.65):
        super().__init__(contamination=contamination,
                         zscore_threshold=zscore_threshold,
                         risk_threshold=risk_threshold)
        if rules_dir is None:
            rules_dir = Path(__file__).resolve().parent.parent.parent \
                / "detection-as-code" / "rules" / "vpn"
        self.rules_dir = Path(rules_dir)
        self.per_event, self.correlations = load_sigma_rules(self.rules_dir)
        for key in self.per_event:
            if key not in RULE_CONFIDENCE and key != "vpn_session_start":
                raise ValueError(f"no confidence configured for Sigma rule {key}")
        # Fit-time calibration state (set in fit()).
        self.user_stats_ = None
        self.global_mean_ = None
        self.global_std_ = None
        self.if_min_ = None
        self.if_max_ = None

    # -- feature extraction with fit-time statistics -------------------
    def _features(self, df, reference_df=None):
        df = df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df["hour_of_day"] = df["timestamp"].dt.hour
        df["day_of_week"] = df["timestamp"].dt.dayofweek
        df["is_off_hours"] = ((df["hour_of_day"] < 6) | (df["hour_of_day"] > 22)).astype(int)
        df["is_weekend"] = (df["day_of_week"] >= 5).astype(int)
        df["date"] = df["timestamp"].dt.date

        # Per-user duration baseline: fit-time training stats if available,
        # else the scored frame's own stats (v1/v2 behaviour, fit only).
        if self.user_stats_ is not None:
            df = df.merge(self.user_stats_, on="user", how="left")
            df["user_mean_dur"] = df["user_mean_dur"].fillna(self.global_mean_)
            df["user_std_dur"] = df["user_std_dur"].fillna(self.global_std_)
        else:
            stats = df.groupby("user")["duration_sec"].agg(["mean", "std"]).reset_index()
            stats.columns = ["user", "user_mean_dur", "user_std_dur"]
            stats["user_std_dur"] = stats["user_std_dur"].fillna(1.0).clip(lower=1.0)
            df = df.merge(stats, on="user", how="left")

        # Sessions per user per day: from the full day's logs when a reference
        # corpus is supplied (the Sigma correlation's semantics), else the
        # scored frame (v1/v2 behaviour).
        count_src = reference_df if reference_df is not None else df
        count_src = count_src.copy()
        count_src["timestamp"] = pd.to_datetime(count_src["timestamp"])
        count_src["date"] = count_src["timestamp"].dt.date
        daily = count_src.groupby(["user", "date"]).size().reset_index(name="sessions_per_day")
        df = df.merge(daily, on=["user", "date"], how="left")
        df["sessions_per_day"] = df["sessions_per_day"].fillna(1)

        df["duration_zscore"] = (df["duration_sec"] - df["user_mean_dur"]) / df["user_std_dur"]
        df["bytes_ratio"] = df["bytes_sent"] / (df["bytes_recv"] + 1)
        feature_cols = [
            "duration_sec", "hour_of_day", "day_of_week",
            "is_off_hours", "is_weekend", "sessions_per_day",
            "duration_zscore", "bytes_ratio",
        ]
        return df, feature_cols

    def fit(self, df: pd.DataFrame):
        """Train on baseline (assumed normal) sessions; record calibration."""
        feats, self.feature_cols = self._features(df)
        X = self.scaler.fit_transform(feats[self.feature_cols].fillna(0).values)
        self.model.fit(X)
        # Fit-time user duration stats (training normals only).
        stats = df.groupby("user")["duration_sec"].agg(["mean", "std"]).reset_index()
        stats.columns = ["user", "user_mean_dur", "user_std_dur"]
        stats["user_std_dur"] = stats["user_std_dur"].fillna(1.0).clip(lower=1.0)
        self.user_stats_ = stats
        self.global_mean_ = float(df["duration_sec"].mean())
        self.global_std_ = max(float(df["duration_sec"].std()), 1.0)
        # Fit-time Isolation Forest decision range (training data only).
        raw = self.model.decision_function(X)
        self.if_min_, self.if_max_ = float(raw.min()), float(raw.max())
        self.fitted = True
        print(f"[+] Detector v3 trained on {len(df)} baseline sessions "
              f"(IF decision range [{self.if_min_:.3f}, {self.if_max_:.3f}])")

    def _rule_hits(self, feats, reference_df=None):
        """Evaluate the loaded Sigma rules. Returns (conf, hit_name) arrays."""
        n = len(feats)
        rule_conf = np.zeros(n)
        hit_name = np.array([""] * n, dtype=object)
        events = [_row_event(r) for _, r in feats.iterrows()]

        for key, rule in self.per_event.items():
            if rule.get("level") == "informational":
                continue  # base rule: only meaningful inside a correlation
            conf = RULE_CONFIDENCE[key]
            for i, ev in enumerate(events):
                if _evaluate(ev, rule["_session_detection"]) and conf > rule_conf[i]:
                    rule_conf[i] = conf
                    hit_name[i] = key

        for corr in self.correlations:
            c = corr["correlation"]
            conf = RULE_CONFIDENCE[corr["_file_stem"]]
            # Count base-rule matches per (user, day) over the reference
            # corpus (full day) when available, else the scored frame.
            src = feats if reference_df is None else reference_df
            src_events = []
            src = src.copy()
            src["timestamp"] = pd.to_datetime(src["timestamp"])
            for _, r in src.iterrows():
                ev = {
                    "event_type": "session_start",
                    "hour": int(pd.to_datetime(r["timestamp"]).hour),
                    "duration_sec": float(r["duration_sec"]),
                    "bytes_sent": float(r["bytes_sent"]),
                    "user": r["user"],
                    "date": pd.to_datetime(r["timestamp"]).date(),
                }
                src_events.append(ev)
            counts = {}
            for ev in src_events:
                if any(_evaluate(ev, b["_session_detection"]) for b in corr["_base"]):
                    k = (ev["user"], ev["date"])
                    counts[k] = counts.get(k, 0) + 1
            fires = lambda n: _COUNT_OPS[corr["_op"]](n, corr["_threshold"])
            for i, ev in enumerate(events):
                day = feats.iloc[i]["date"] if "date" in feats.columns \
                    else pd.to_datetime(feats.iloc[i]["timestamp"]).date()
                if fires(counts.get((ev["user"], day), 0)) and conf > rule_conf[i]:
                    rule_conf[i] = conf
                    hit_name[i] = "vpn_session_burst"
        return rule_conf, hit_name

    def score(self, df: pd.DataFrame, reference_df: pd.DataFrame = None) -> pd.DataFrame:
        if not self.fitted:
            raise RuntimeError("Call .fit() before .score()")
        feats, _ = self._features(df, reference_df=reference_df)
        X = self.scaler.transform(feats[self.feature_cols].fillna(0).values)

        raw = self.model.decision_function(X)
        if_risk = 1 - (raw - self.if_min_) / (self.if_max_ - self.if_min_ + 1e-9)
        if_risk = np.clip(if_risk, 0, 1)
        z_risk = np.clip(np.abs(feats["duration_zscore"].fillna(0).values) / 6.0, 0, 1)
        behavioural = np.clip(0.625 * if_risk + 0.375 * z_risk, 0, 1)

        rule_conf, hit_name = self._rule_hits(feats, reference_df=reference_df)
        risk = np.maximum(behavioural, rule_conf)

        out = df.copy().reset_index(drop=True)
        out["risk_score"] = np.round(risk, 4)
        out["behavioural_score"] = np.round(behavioural, 4)
        out["rule_hit"] = hit_name
        # A rule hit IS an alert; the threshold governs the behavioural blend.
        out["flagged"] = ((hit_name != "") | (behavioural >= self.risk_threshold)).astype(int)
        out["duration_zscore"] = feats["duration_zscore"].values.round(2)
        return out
