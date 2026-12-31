# Behavioral baseline fixtures

Samples for the behavioral (new-terms) analytic in `tools/behavioral.py`, kept
separate from `../logs/` because they are a baseline + a test case, not the
per-rule labeled samples the signature rules use.

- `baseline_normal.jsonl` - normal operation; defines the known (source, written
  address) pairs.
- `sample_behavioral_anomaly.jsonl` - a source writing an address it never wrote
  in the baseline (a novel-write anomaly).
