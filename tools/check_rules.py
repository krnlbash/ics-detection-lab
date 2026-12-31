#!/usr/bin/env python3
"""Offline logic check for the detection rules.

This is NOT a SIEM run. It reimplements the matching LOGIC of each rule
(field conditions, qty threshold, rate window) and applies it to the sample
logs in data/logs/, as a fast smoke test before porting to Wazuh/Sigma:
each attack fixture should fire its own rule and nothing else, and the benign
fixture should fire nothing. Real validation happens in Wazuh (see
docs/methodology.md).

Usage: python tools/check_rules.py
"""
import json, re, glob, os, datetime, sys

QTY = re.compile(r"^\d{2,}$")            # bulk read: qty >= 10
FLOOD_COUNT, FLOOD_WINDOW = 20, 5        # >= 20 decisions / 5s from one src


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def unauthorized_write(ev):
    return any(e.get("event") == "decision" and e.get("reason") == "untrusted-ip"
               for e in ev)


def bulk_read(ev):
    return any(e.get("event") == "decision" and str(e.get("fc")) in {"1", "2", "3", "4"}
               and QTY.match(str(e.get("qty", "")))
               for e in ev)


def request_flood(ev):
    by_src = {}
    for e in ev:
        if e.get("event") != "decision":
            continue
        by_src.setdefault(e["src"], []).append(
            datetime.datetime.fromisoformat(e["ts"]))
    for times in by_src.values():
        times.sort()
        for i, t0 in enumerate(times):
            if sum(1 for t in times[i:]
                   if (t - t0).total_seconds() <= FLOOD_WINDOW) >= FLOOD_COUNT:
                return True
    return False


RULES = [("unauthorized-write", unauthorized_write),
         ("bulk-read", bulk_read),
         ("request-flood", request_flood)]

# Which rule each fixture is expected to fire (for the self-check exit code).
EXPECTED = {
    "sample_unauthorized_write.jsonl": {"unauthorized-write"},
    "sample_enumerate.jsonl": {"bulk-read"},
    "sample_flood.jsonl": {"request-flood"},
    "sample_benign_poll.jsonl": set(),
}


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ok = True
    print(f"{'fixture':34} {'fired':24} {'expected'}")
    for path in sorted(glob.glob(os.path.join(here, "data", "logs", "*.jsonl"))):
        ev = load(path)
        fired = {name for name, fn in RULES if fn(ev)}
        name = os.path.basename(path)
        exp = EXPECTED.get(name)
        mark = ""
        if exp is not None and fired != exp:
            ok = False
            mark = "  <-- MISMATCH"
        print(f"{name:34} {','.join(sorted(fired)) or '-':24} "
              f"{','.join(sorted(exp)) if exp is not None else '(unlisted)'}{mark}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
