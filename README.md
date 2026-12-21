# VPN Anomaly Detection

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)

Behavioural VPN anomaly detection with per-user baselining. Isolation Forest for
the global view, a per-user z-score so each account is judged against its own
habits rather than a fixed threshold, and a rule layer for the patterns you can
simply write down. Exports SIEM-ready alerts in JSON and CEF. Sigma versions of
the rules, mapped to MITRE ATT&CK and tested in CI, live in
[detection-as-code](https://github.com/rangarajusaivivek/detection-as-code).

Independent project. Builds on the idea behind my 2022 BTech capstone (FUVOT,
VIT-AP), rewritten as a machine-learning detector.

Author: Sai Vivek Rangaraju

Preprint: "When the Rules Could Not Fire: Measuring and Repairing a Hybrid VPN Anomaly Detector" — https://doi.org/10.5281/zenodo.25315272

---

## Read this first: v1 shipped broken, and the repository shows both versions

The first version of this detector flagged **2 of every 30 attacks** on its
reference dataset (seed 42), and 13 of 152 across five other seeds. Its README
quoted a precision figure of 1.000, which was true and useless — it had perfect
precision because it almost never fired. I had never computed recall.

Measuring it properly turned up three defects, all of the same kind: **a
threshold chosen in the abstract and never compared against the data it had to
fire on.**

1. **The rule layer could not reach the alert threshold.** v1 scored sessions as
   `0.50 * isolation_forest + 0.30 * z_score + 0.20 * rule_boost`. `rule_boost`
   maxes at 0.70, so after its weight the whole rule layer could contribute at
   most **0.14** against an alert threshold of **0.65**. A session could trip an
   explicit rule and score nowhere near an alarm. Three of the four rules had
   never fired once.

2. **The generator did not contain one of the attacks it labelled.** The
   high-frequency rule fires above 10 sessions per user per day. The labelled
   high-frequency sessions peaked at **8**, median 3; the whole dataset peaked at
   **9**. The rule was unsatisfiable by construction, because the generator set a
   short duration on a *single* session and called it a scripted burst.

3. **Rapid-disconnect sessions were generated outside their own rule.** Durations
   are drawn uniformly from 5 to 45 seconds; the rule fires below 30, so about
   a third of labelled sessions (9 of 23 in the seed-42 dataset) sit in the
   30–45 second band and cannot trip it. That is why the class still tops out
   around 68% recall.

Both detectors and both generators are in the repository so the comparison is
reproducible, and `benchmark.py` prints every number below.

The full story is in the write-up:
[I measured my own anomaly detector. It was catching 2 of every 30 attacks.](https://rangarajusaivivek.github.io/writing/measuring-my-own-detector.html)

## Measured results

5 seeds (0–4), each generating its own dataset, 70/30 split, alert threshold
0.65, synthetic data. Metrics are averaged over seeds; per-class counts are
summed.

**On the original generator** — the high-frequency attack is effectively absent
from the data:

| | v1 | v2 |
| --- | --- | --- |
| Precision | 1.000 | 0.830 |
| Recall | 0.088 | **0.664** |
| F1 | 0.159 | **0.725** |
| False-positive rate | 0.0000 | 0.0192 |
| Average precision | 0.556 | **0.815** |

**On the fixed generator** — all four attacks present:

| | v1 | v2 |
| --- | --- | --- |
| Precision | 1.000 | 0.832 |
| Recall | 0.100 | **0.926** |
| F1 | 0.181 | **0.866** |
| False-positive rate | 0.0000 | 0.0183 |
| Average precision | 0.734 | **0.950** |

Per attack class, at threshold 0.65, totals over 5 seeds on the fixed generator:

| Attack class | v1 | v2 |
| --- | --- | --- |
| Long duration | 14/28 (50%) | 28/28 (100%) |
| Off hours | 0/26 (0%) | 26/26 (100%) |
| Rapid disconnect | 0/34 (0%) | 23/34 (68%) |
| High frequency | 0/68 (0%) | 68/68 (100%) |

Note what fixing the data alone did for v1: recall 0.088 → 0.100. It barely
moved. The scoring defect was the dominant problem, and the broken
generator had been concealing how bad it was by never exercising three rules.

v2 pays a real price — a 1.8% false-positive rate and precision of 0.83, where v1
had none and 1.000. That is the correct trade. A detector with no false positives
and 9% recall is not cautious;
it is an off switch with a dashboard.

## What changed in v2

Rules became first-class detections carrying their own calibrated confidence, and
the score takes the strongest signal instead of a blend:

```
risk = max(behavioural_blend, best_rule_confidence)
```

A rule hit now alerts regardless of what Isolation Forest thinks, which is how a
rule is supposed to behave. The unsupervised blend still handles sessions no rule
describes.

## What changed in v3 (December 2026)

v3 closes the loop v2 left open: the detector now loads the actual published
Sigma rules from [detection-as-code](https://github.com/rangarajusaivivek/detection-as-code)
instead of re-implementing them in code, so the rules and the in-code rule
layer are one tested artefact. Scoring is batch-independent (session counts
are computed per full day, not per scored batch), the rapid-disconnect label
bug is fixed, and the alert threshold is calibrated on training data only.

An earlier claim for this detector — 99.33% precision at a 0.03%
false-positive rate, false positives 74 → 1 — could not be reproduced from
any public configuration of this code (any threshold, split, dataset size,
or scoring unit), and no trace of it exists in this repository's history.
It is withdrawn. The numbers below are the reproduced v3 results.

**v3 results** — 5 seeds (0–4), v3 generator, synthetic data. The calibrated
threshold (0.90, set on training data only) is the reported configuration.
Stated plainly: v3 at a fixed 0.65 threshold is worse than v2 on per-session
precision — that is the price of the batch-independence fix — and at the
calibrated threshold the rules alone carry the synthetic data.

| | v3 (calibrated 0.90), per session | v3 (calibrated 0.90), account-day |
| --- | --- | --- |
| Precision | 0.877 ± 0.157 | 0.990 ± 0.024 |
| Recall | 1.000 ± 0.000 | 1.000 |
| F1 | 0.928 ± 0.097 | 0.995 |
| False-positive rate | 0.0164 ± 0.0166 | 0.0007 ± 0.0016 |
| False positives (total, 5 seeds) | 22 | 1 |

`python benchmark_v3.py` reproduces every number above.

## How it works

```
VPN session logs  ->  feature extraction  ->  scoring  ->  alert
     (raw)            duration, hour,         Isolation      JSON / CEF
                      sessions/day,           Forest +       for Splunk,
                      per-user z-score        rules          ArcSight
```

Features per session: duration, hour of day, day of week, sessions per user per
day, duration z-score against that user's own baseline, and deviation from their
typical session length.

## Run it

```bash
pip install -r requirements.txt

python main.py          # end-to-end demo: generate, score, export alerts
python benchmark.py     # reproduce every number in this README
python benchmark_v3.py  # reproduce the v3 numbers above
```

## Layout

```
detector/anomaly_detector.py     v1 scorer, kept for comparison
detector/detector_v2.py          v2 scorer: rules as first-class detections
detector/detector_v3.py          v3 scorer: loads the published Sigma rules
detector/test_detector_v3.py     boundary checks for the v3 rule loader
data/generate_vpn_logs.py        original generator
data/generate_vpn_logs_v2.py     fixed generator: real high-frequency bursts
data/generate_vpn_logs_v3.py     v3 generator: rapid-disconnect 5–29s
siem/siem_formatter.py           JSON, CEF and CSV alert export
benchmark.py                     reproduces the results table
benchmark_v3.py                  reproduces the v3 results
main.py                          end-to-end demo
```

## Limitations

This is synthetic data from the generators in this repository, about 300 test sessions
per seed. The results show the scoring is sound and the rules are reachable. They
say nothing about real VPN traffic, where base rates, noise and the definition of
normal are all harder.

Rapid disconnect remains around 68% because its rule and its generator disagree about
what "rapid" means. I have left that visible rather than tuning the threshold
until the number looked better.
