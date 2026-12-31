"""Reference implementation of the detection logic, kept in one place so the
offline check and the test suite agree. This mirrors the committed Sigma/Wazuh
rules; it is a logic model for testing, not a SIEM.
"""
import json, datetime

BULK_THRESHOLD = 10          # read qty treated as a block read
FLOOD_COUNT, FLOOD_WINDOW = 20, 5      # decisions / seconds from one source
OPCUA_FAIL_COUNT, OPCUA_FAIL_WINDOW = 5, 30

READ_FC = {1, 2, 3, 4}
WRITE_FC = {5, 6, 15, 16}
PROTECTED_ADDR = {16, 17, 100, 101}


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _ts(e):
    return datetime.datetime.fromisoformat(e["ts"])


def _rate_exceeds(events, match, window, count):
    by_src = {}
    for e in events:
        if match(e):
            by_src.setdefault(e.get("src"), []).append(_ts(e))
    for times in by_src.values():
        times.sort()
        for i, t0 in enumerate(times):
            if sum(1 for t in times[i:] if (t - t0).total_seconds() <= window) >= count:
                return True
    return False


def unauthorized_write(events):
    return any(e.get("event") == "decision" and e.get("reason") == "untrusted-ip"
               for e in events)


def bulk_read(events):
    return any(e.get("event") == "decision" and e.get("fc") in READ_FC
               and int(e.get("qty", 0)) >= BULK_THRESHOLD
               for e in events)


def critical_write(events):
    return any(e.get("event") == "decision" and e.get("fc") in WRITE_FC
               and int(e.get("addr", -1)) in PROTECTED_ADDR
               for e in events)


def request_flood(events):
    return _rate_exceeds(events, lambda e: e.get("event") == "decision",
                         FLOOD_WINDOW, FLOOD_COUNT)


def opcua_auth_burst(events):
    return _rate_exceeds(events, lambda e: e.get("event") == "auth-failure",
                         OPCUA_FAIL_WINDOW, OPCUA_FAIL_COUNT)


RULES = {
    "unauthorized_write": unauthorized_write,
    "bulk_read": bulk_read,
    "critical_write": critical_write,
    "request_flood": request_flood,
    "opcua_auth_burst": opcua_auth_burst,
}


def fired(events):
    return {name for name, fn in RULES.items() if fn(events)}
