"""Behavioral / baseline detection: flag a source writing a register it has
never written before (a 'new-terms' anomaly), instead of a fixed signature.

This models the analytic SIEMs implement as new-terms / rare-value rules
(Elastic `new_terms`, or Wazuh via CDB allowlists). It learns a baseline of
(source.ip, written address) pairs from normal traffic, then flags writes whose
pair was never seen. Reference logic for testing, not a SIEM.
"""
import json


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _get(e, path, default=None):
    cur = e
    for key in path.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _write_key(e):
    return (_get(e, "source.ip"), int(_get(e, "modbus.address", -1)))


def learn_write_targets(events):
    """Baseline: the set of (source.ip, address) pairs seen writing normally."""
    return {_write_key(e) for e in events if _get(e, "event.action") == "modbus-write"}


def novel_writes(baseline, events):
    """Writes whose (source.ip, address) pair is not in the baseline."""
    return [e for e in events
            if _get(e, "event.action") == "modbus-write" and _write_key(e) not in baseline]
