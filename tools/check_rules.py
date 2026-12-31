#!/usr/bin/env python3
"""Offline logic check + metrics for the detection rules.

NOT a SIEM run. It applies the reference logic in detect.py to the labeled
samples in data/logs/ and reports which rule each fired, plus per-rule
precision/recall over the set. A fast smoke test before porting to Wazuh/Zeek;
real validation happens there (see docs/methodology.md).

Usage: python tools/check_rules.py
"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect        # noqa: E402
import metrics       # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    labels = json.load(open(os.path.join(ROOT, "dataset", "labels.json")))
    print(f"{'sample':34} {'fired':22} {'label'}")
    ok = True
    for name, label in sorted(labels.items()):
        fired = detect.fired(detect.load(os.path.join(ROOT, "data", "logs", name)))
        expected = set() if label == "benign" else {label}
        mark = "" if fired == expected else "  <-- MISMATCH"
        if fired != expected:
            ok = False
        print(f"{name:34} {','.join(sorted(fired)) or '-':22} {label}{mark}")

    print("\nper-rule metrics (synthetic fixture set):")
    print(f"  {'rule':20} {'TP':>3} {'FP':>3} {'FN':>3} {'prec':>6} {'rec':>6}")
    for rule, s in metrics.per_rule_scores().items():
        print(f"  {rule:20} {s['tp']:>3} {s['fp']:>3} {s['fn']:>3} "
              f"{s['precision']:>6.2f} {s['recall']:>6.2f}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
