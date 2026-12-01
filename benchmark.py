"""
Reproduce the numbers in the README.
======================================
Author: Sai Vivek Rangaraju

Benchmarks v1 against v2, on both the v1 generator and the fixed v2 generator,
over 5 seeds at the shipped alert threshold. Prints per-attack-class recall so
the claims in the README can be checked rather than trusted.

    python benchmark.py
"""
import os
import tempfile

import numpy as np
from sklearn.metrics import average_precision_score

from data.generate_vpn_logs import generate_dataset as gen_v1
from data.generate_vpn_logs_v2 import generate_dataset as gen_v2
from detector.anomaly_detector import VPNAnomalyDetector
from detector.detector_v2 import VPNDetectorV2

THRESHOLD = 0.65
SEEDS = range(5)
CLASSES = ["long_duration", "off_hours", "rapid_disconnect", "high_frequency"]
OUT = os.path.join(tempfile.gettempdir(), "vpn_bench")


def run(detector_cls, generator):
    totals = np.zeros(4)
    aps, per = [], {}
    for seed in SEEDS:
        np.random.seed(seed)
        df = generator(output_dir=OUT, seed=seed)
        split = int(len(df) * 0.7)
        train, test = df.iloc[:split].copy(), df.iloc[split:].copy()
        det = detector_cls(contamination=0.05, zscore_threshold=3.0,
                           risk_threshold=THRESHOLD)
        det.fit(train[train.is_anomaly == 0])
        scored = det.score(test)

        y = scored["is_anomaly"].values
        pred = (scored["risk_score"].values >= THRESHOLD).astype(int)
        tp = ((pred == 1) & (y == 1)).sum()
        fp = ((pred == 1) & (y == 0)).sum()
        fn = ((pred == 0) & (y == 1)).sum()
        tn = ((pred == 0) & (y == 0)).sum()

        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        fpr = fp / (fp + tn) if fp + tn else 0.0
        totals += [precision, recall, f1, fpr]
        aps.append(average_precision_score(y, scored["risk_score"].values))

        for cls in CLASSES:
            sub = scored[scored.get("anomaly_type", "") == cls]
            if len(sub) == 0:
                continue
            bucket = per.setdefault(cls, [0, 0])
            bucket[0] += int((sub["risk_score"] >= THRESHOLD).sum())
            bucket[1] += len(sub)

    precision, recall, f1, fpr = totals / len(list(SEEDS))
    return precision, recall, f1, fpr, float(np.mean(aps)), per


def table(title, generator):
    print(f"\n{title}")
    print(f"{'':<6}{'precision':>11}{'recall':>9}{'F1':>8}{'FPR':>9}{'avg prec':>10}")
    print("-" * 53)
    results = {}
    for label, cls in (("v1", VPNAnomalyDetector), ("v2", VPNDetectorV2)):
        p, r, f, fpr, ap, per = run(cls, generator)
        results[label] = per
        print(f"{label:<6}{p:>11.3f}{r:>9.3f}{f:>8.3f}{fpr:>9.4f}{ap:>10.3f}")
    print("-" * 53)
    print(f"{'class':<20}{'v1':>14}{'v2':>14}")
    for cls in CLASSES:
        a = results["v1"].get(cls, [0, 0])
        b = results["v2"].get(cls, [0, 0])
        fa = f"{a[0]}/{a[1]} ({a[0] / a[1] * 100:.0f}%)" if a[1] else "absent"
        fb = f"{b[0]}/{b[1]} ({b[0] / b[1] * 100:.0f}%)" if b[1] else "absent"
        print(f"{cls:<20}{fa:>14}{fb:>14}")


if __name__ == "__main__":
    print(f"5 seeds, 70/30 split, alert threshold {THRESHOLD}, synthetic data.")
    table("ON THE ORIGINAL GENERATOR (high-frequency attack absent from the data)", gen_v1)
    table("ON THE FIXED GENERATOR (all four attacks present)", gen_v2)
