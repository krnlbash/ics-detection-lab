# Behavioral / baseline detection

The signature rules fire on a fixed condition. A behavioral rule instead learns
what normal looks like and flags deviation, which catches attacks that stay
inside the signature rules' blind spots (for example a write that is in range
and from a plausible source, but to a point that source has never touched).

`tools/behavioral.py` implements the simplest useful version: a **new-terms**
detector. It learns the set of `(source.ip, written address)` pairs from a
baseline of normal traffic, then flags any write whose pair was never seen.

```bash
python -m pytest tests/test_behavioral.py -q
```

Fixtures are in `../data/behavioral/`. In a real SIEM this maps to:

- **Elastic** - a `new_terms` rule over `source.ip` + `modbus.address`.
- **Wazuh** - maintain a CDB allowlist of known (source, address) pairs and
  alert on anything not in it.

## Limits

A new-terms detector needs a clean baseline; if the baseline already contains
the attack, it learns the attack as normal. It also needs enough history to
avoid flagging rare-but-legitimate operations. These are the standard
behavioral-detection tradeoffs, and documenting them is part of the point.
