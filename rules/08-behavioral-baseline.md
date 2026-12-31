# 8 - Behavioral: novel write (new-terms)

Summary: a source writes a register it has never written before. Unlike the
signature rules, this is learned from a baseline rather than a fixed condition,
so it catches in-range writes from plausible sources that are still abnormal.

## Attack
Any write to a point a given source has not written before, for example:
```bash
./build/modbus_toolkit 127.0.0.1 15020 spoof-track 2 90 50 200 150
```
if that source has only ever written track 0/1 in the baseline.

## Data source
Gateway ECS log, compared against a learned baseline of (`source.ip`,
`modbus.address`) write pairs.

## Detection logic
`tools/behavioral.py` learns the baseline write pairs and flags any write whose
pair is new. See [`docs/behavioral.md`](../docs/behavioral.md) and
`tests/test_behavioral.py`. In a SIEM this is an Elastic `new_terms` rule or a
Wazuh CDB allowlist.

## Example alert
TODO: capture from Elastic new_terms or a Wazuh CDB rule.

## False positives
To document and tune:
- A rare but legitimate operation looks novel. Needs a clean, representative
  baseline and enough history. See the limits in docs/behavioral.md.

## MITRE ATT&CK for ICS
Impair Process Control: Modify Parameter (T0836) (detected behaviorally).

## Status
draft
