# Metrics and tuning

Detection engineering lives on the false-positive / true-positive tradeoff.
This records how each rule is measured and why its threshold is set where it is.

## How it is measured

`tools/metrics.py` applies the reference logic in `tools/detect.py` to the
labeled samples in `../dataset/` and computes, per rule, true positives, false
positives, false negatives, precision, and recall. The pytest suite asserts the
logic fires on exactly its own positives. Run it:

```bash
python tools/check_rules.py       # fire table + metrics
python -m pytest tests/ -q        # assertions
```

## Current numbers (synthetic fixture set)

Measured over the labeled fixtures in `../data/logs/`:

| Rule | TP | FP | FN | Precision | Recall |
|------|----|----|----|-----------|--------|
| unauthorized_write | 1 | 0 | 0 | 1.00 | 1.00 |
| bulk_read | 1 | 0 | 0 | 1.00 | 1.00 |
| request_flood | 1 | 0 | 0 | 1.00 | 1.00 |
| opcua_auth_burst | 1 | 0 | 0 | 1.00 | 1.00 |

These are perfect because the fixture set is small and built to separate the
classes. They show the logic is internally consistent, not that the rules are
good in the field. The honest numbers come from re-running this over real
captured traffic (attack and benign) from a Wazuh/Zeek deployment; replace the
fixtures and the table updates itself.

## Threshold choices

- **unauthorized_write**: no threshold. Any write denied as `untrusted-ip` is
  high-confidence; the only false positive is a trusted console whose IP moved.
- **bulk_read (qty >= 10)**: a normal poll reads a few named points; a block
  read of ten or more coils/registers is the enumeration signature. Raise the
  threshold above the largest legitimate block read in your environment.
- **request_flood (>= 20 in 5s)**: set above the busiest legitimate client's
  burst rate. Lower it and a fast poller false-positives; raise it and a slow
  flood slips through. Tune against a captured baseline.
- **opcua_auth_burst (>= 5 in 30s)**: a few failures are normal (fat-fingered
  login, stale token); a burst is probing. Tune to the client's retry behavior.
