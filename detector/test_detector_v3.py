"""Boundary checks for the v3 Sigma-rule loader.

Run:  python -m detector.test_detector_v3     (from the vpn-detector dir)

Builds one synthetic session per boundary case from the published Sigma rules
and asserts the v3 loader fires exactly where the CI harness says it should:
off-hours hour 3 fires / hour 4 does not; 29s fires / 30s does not; 8h +
500MB fires, 8h without the bytes does not, short session with 500MB does
not; 11 sessions in a day fires the burst correlation / 10 does not. The
detector is fitted on a small normal frame first (the rule layer does not
depend on the fit, but score() requires it).

Exit code 0 = all checks pass.
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from detector.detector_v3 import VPNDetectorV3, load_sigma_rules

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "detection-as-code" / "rules" / "vpn"


def session(user="alice@corp.com", ts="2026-01-15 12:00:00", duration=3600,
            sent=5_000_000, recv=20_000_000):
    return {"timestamp": ts, "user": user, "src_ip": "192.168.1.1",
            "dst_ip": "10.0.1.1", "duration_sec": duration,
            "bytes_sent": sent, "bytes_recv": recv, "protocol": "UDP",
            "is_anomaly": 0, "anomaly_type": "normal"}


def main():
    per_event, correlations = load_sigma_rules(RULES_DIR)
    assert set(per_event) == {"vpn_offhours_session", "vpn_rapid_disconnect",
                              "vpn_long_session_exfil", "vpn_session_start"}, \
        f"unexpected rules loaded: {sorted(per_event)}"
    assert len(correlations) == 1, "expected exactly one correlation"
    print(f"[ok] loaded {len(per_event)} single-event rules + "
          f"{len(correlations)} correlation from {RULES_DIR}")

    det = VPNDetectorV3(rules_dir=RULES_DIR)
    normals = pd.DataFrame([session(ts=f"2026-01-0{d} 12:00:00")
                            for d in range(1, 8)])
    det.fit(normals)

    cases = [
        ("off-hours hour 3 fires", [session(ts="2026-01-15 03:30:00")],
         {"vpn_offhours_session"}),
        ("off-hours hour 4 does not", [session(ts="2026-01-15 04:30:00")], set()),
        ("off-hours hour 23 does not (Sigma window is 00-03)",
         [session(ts="2026-01-15 23:30:00")], set()),
        ("29s fires", [session(duration=29)], {"vpn_rapid_disconnect"}),
        ("30s does not", [session(duration=30)], set()),
        ("8h + 500MB fires",
         [session(duration=28800, sent=500_000_000)], {"vpn_long_session_exfil"}),
        ("8h without bytes does not",
         [session(duration=28800, sent=1000)], set()),
        ("short session with 500MB does not",
         [session(duration=3600, sent=500_000_000)], set()),
        ("11 sessions in a day fires burst",
         [session(ts=f"2026-01-15 {h:02d}:00:00") for h in range(8, 19)],
         {"vpn_session_burst"}),
        ("10 sessions in a day does not",
         [session(ts=f"2026-01-15 {h:02d}:00:00") for h in range(8, 18)], set()),
    ]
    failures = 0
    for name, rows, expected in cases:
        df = pd.DataFrame(rows)
        scored = det.score(df, reference_df=df)
        got = set(scored.loc[scored["rule_hit"] != "", "rule_hit"])
        ok = got == expected
        failures += 0 if ok else 1
        print(f"[{'ok' if ok else 'FAIL'}] {name}: expected {sorted(expected) or '[]'}, "
              f"got {sorted(got) or '[]'}")
    print(f"\n{len(cases)} check(s) run, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
