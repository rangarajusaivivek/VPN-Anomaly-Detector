"""
Reproduce the v3 numbers (and the v1/v2 comparison on the v3 generator).
=========================================================================
Author: Sai Vivek Rangaraju (v3 rework: Phase-1 code worker, Dec 2026)

    python benchmark_v3.py

One command, no arguments. Prints, for each generator (v2 and v3):
  - per-seed precision / recall / F1 / FPR for v2 (baseline) and v3 at the
    fixed 0.65 threshold, plus mean +/- std across all 5 seeds;
  - v3 with a train-only calibrated threshold (fit on 80% of train, threshold
    swept on the remaining 20% calibration slice, refit on full train);
  - per-attack-class recall totals;
  - the account-day secondary metric: burst alerts scored per (user, day),
    the unit an analyst triages, reported ALONGSIDE the per-session numbers,
    never replacing them.

Protocol (same as benchmark.py): 5 seeds (0-4), each its own dataset of
~1,000 synthetic sessions, chronological 70/30 train/test split, detector
fitted on normal training sessions only. The test set is never used to choose
a threshold or any other parameter.

All results are synthetic-lab only. Nothing here is a claim about real VPN
traffic.
"""
import os
import tempfile

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from data.generate_vpn_logs_v2 import generate_dataset as gen_v2
from data.generate_vpn_logs_v3 import generate_dataset as gen_v3
from detector.detector_v2 import VPNDetectorV2
from detector.detector_v3 import VPNDetectorV3

THRESHOLD = 0.65
SEEDS = range(5)
CLASSES = ["long_duration", "off_hours", "rapid_disconnect", "high_frequency"]
OUT = os.path.join(tempfile.gettempdir(), "vpn_bench_v3")
RULE_NAMES = {"vpn_offhours_session": "off_hours",
              "vpn_rapid_disconnect": "rapid_disconnect",
              "vpn_long_session_exfil": "long_duration",
              "vpn_session_burst": "high_frequency"}


def metrics_from_flags(y, flagged, risk):
    y = np.asarray(y)
    pred = np.asarray(flagged).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    ap = average_precision_score(y, risk) if len(np.unique(y)) > 1 else 0.0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=p, recall=r, f1=f1,
                fpr=fpr, ap=float(ap))


def calibrate_threshold(det_cls, train, seed):
    """Pick the behavioural threshold on TRAIN data only.

    Fit on the first 80% of train, sweep thresholds 0.50-0.90 on the remaining
    20% (calibration slice, normals + anomalies), pick max F1, ties broken
    toward the higher threshold (fewer false positives). Returns the threshold.
    """
    cut = int(len(train) * 0.8)
    fit_df, cal_df = train.iloc[:cut], train.iloc[cut:]
    det = det_cls(contamination=0.05, zscore_threshold=3.0,
                  risk_threshold=THRESHOLD)
    det.fit(fit_df[fit_df.is_anomaly == 0])
    scored = det.score(cal_df, reference_df=train)
    best_thr, best_f1 = THRESHOLD, -1.0
    for thr in np.arange(0.50, 0.901, 0.05):
        flagged = ((scored["rule_hit"] != "") |
                   (scored["behavioural_score"] >= thr)).astype(int)
        m = metrics_from_flags(scored["is_anomaly"], flagged,
                               scored["risk_score"])
        if m["f1"] > best_f1 + 1e-9 or (abs(m["f1"] - best_f1) <= 1e-9 and thr > best_thr):
            best_f1, best_thr = m["f1"], float(thr)
    return best_thr


def account_day_metrics(scored):
    """Secondary metric: burst alerts scored per (user, day). A burst is one
    alert per account-day; normal sessions on a burst day are part of that
    alert, not separate false positives. Other sessions stay per-session."""
    s = scored.copy()
    s["date"] = pd.to_datetime(s["timestamp"]).dt.date
    # v2 names the burst hit "high_frequency"; v3 names it after the Sigma
    # rule file, "vpn_session_burst". Both mean the same detection.
    burst = s["rule_hit"].isin(["vpn_session_burst", "high_frequency"])
    s["unit"] = np.where(burst,
                         s["user"] + "|" + s["date"].astype(str),
                         "sess:" + s.index.astype(str))
    u = s.groupby("unit").agg(y=("is_anomaly", "max"),
                              flagged=("flagged", "max"),
                              risk=("risk_score", "max"))
    return metrics_from_flags(u["y"], u["flagged"], u["risk"])


def run(detector_cls, generator, calibrate=False, rules_only_note=""):
    rows, per_class, ad_rows = [], {}, []
    thresholds = []
    for seed in SEEDS:
        np.random.seed(seed)
        df = generator(output_dir=OUT, seed=seed)
        split = int(len(df) * 0.7)
        train, test = df.iloc[:split].copy(), df.iloc[split:].copy()
        thr = THRESHOLD
        if calibrate:
            thr = calibrate_threshold(detector_cls, train, seed)
            thresholds.append(thr)
        det = detector_cls(contamination=0.05, zscore_threshold=3.0,
                           risk_threshold=thr)
        det.fit(train[train.is_anomaly == 0])
        if detector_cls is VPNDetectorV3:
            scored = det.score(test, reference_df=df)
        else:
            scored = det.score(test)
        flagged = scored["flagged"] if "flagged" in scored else \
            (scored["risk_score"] >= thr).astype(int)
        m = metrics_from_flags(scored["is_anomaly"], flagged, scored["risk_score"])
        rows.append(m)
        ad_rows.append(account_day_metrics(scored))
        for cls in CLASSES:
            sub = scored[scored.get("anomaly_type", "") == cls]
            if len(sub) == 0:
                continue
            b = per_class.setdefault(cls, [0, 0])
            b[0] += int(sub["flagged"].sum())
            b[1] += len(sub)
    return rows, per_class, ad_rows, thresholds


def show(title, rows, per_class, ad_rows, thresholds=None):
    print(f"\n{title}")
    for i, m in enumerate(rows):
        print(f"  seed {i}: P={m['precision']:.3f} R={m['recall']:.3f} "
              f"F1={m['f1']:.3f} FPR={m['fpr']:.4f} AP={m['ap']:.3f} "
              f"(TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']})")
    for k in ("precision", "recall", "f1", "fpr", "ap"):
        vals = [r[k] for r in rows]
        print(f"  {k}: {np.mean(vals):.4f} +/- {np.std(vals, ddof=1):.4f}")
    print(f"  total TP={sum(r['tp'] for r in rows)}  total FP={sum(r['fp'] for r in rows)}")
    if thresholds:
        print(f"  calibrated thresholds per seed: {[f'{t:.2f}' for t in thresholds]}")
    print("  per-class recall (flagged/total over 5 seeds):")
    for cls in CLASSES:
        a = per_class.get(cls, [0, 0])
        print(f"    {cls:<18} {a[0]}/{a[1]} ({a[0]/a[1]*100:.0f}%)" if a[1] else
              f"    {cls:<18} absent")
    print("  account-day secondary metric (burst = one alert per user-day):")
    for k in ("precision", "recall", "fpr"):
        vals = [r[k] for r in ad_rows]
        print(f"    {k}: {np.mean(vals):.4f} +/- {np.std(vals, ddof=1):.4f}")
    print(f"    total FP={sum(r['fp'] for r in ad_rows)}  total TP={sum(r['tp'] for r in ad_rows)}")


if __name__ == "__main__":
    print("5 seeds, 70/30 chronological split, synthetic data. "
          "v3 loads the published Sigma rules; v2 is the baseline.")
    for gname, gen in (("V2 GENERATOR (rapid-disconnect labels 5-45s)", gen_v2),
                       ("V3 GENERATOR (rapid-disconnect labels 5-29s)", gen_v3)):
        print(f"\n{'=' * 72}\n{gname}\n{'=' * 72}")
        rows, per, ad, _ = run(VPNDetectorV2, gen)
        show("v2 (baseline) at fixed threshold 0.65", rows, per, ad)
        rows, per, ad, _ = run(VPNDetectorV3, gen)
        show("v3 (Sigma-aligned, fit-time scoring, full-day counts) at fixed 0.65",
             rows, per, ad)
        rows, per, ad, thrs = run(VPNDetectorV3, gen, calibrate=True)
        show("v3 with train-only calibrated threshold", rows, per, ad, thrs)
