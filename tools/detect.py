"""Reference implementation of the detection logic over the gateway's ECS
telemetry (see modbus-mirage docs/telemetry.md). Kept in one place so the
offline check and the test suite agree; a logic model for testing, not a SIEM.
"""
import json, datetime

BULK_THRESHOLD = 10
FLOOD_COUNT, FLOOD_WINDOW = 20, 5
OPCUA_FAIL_COUNT, OPCUA_FAIL_WINDOW = 5, 30

GATEWAY_DATASET = "modbus_mirage.gateway"
OPCUA_DATASET = "opcua.server"
DNP3_DATASET = "dnp3.outstation"
PROTECTED_ADDR = {16, 17, 100, 101}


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


def _ts(e):
    return datetime.datetime.fromisoformat(e["@timestamp"])


def _is_decision(e):
    return (_get(e, "event.dataset") == GATEWAY_DATASET and _get(e, "event.kind") == "event"
            and str(_get(e, "event.action", "")).startswith("modbus-"))


def _rate_exceeds(events, match, window, count):
    by_src = {}
    for e in events:
        if match(e):
            by_src.setdefault(_get(e, "source.ip"), []).append(_ts(e))
    for times in by_src.values():
        times.sort()
        for i, t0 in enumerate(times):
            if sum(1 for t in times[i:] if (t - t0).total_seconds() <= window) >= count:
                return True
    return False


def unauthorized_write(events):
    return any(_is_decision(e) and _get(e, "event.action") == "modbus-write"
               and _get(e, "modbus.reason") == "untrusted-ip"
               for e in events)


def bulk_read(events):
    return any(_is_decision(e) and _get(e, "event.action") == "modbus-read"
               and int(_get(e, "modbus.quantity", 0)) >= BULK_THRESHOLD
               for e in events)


def critical_write(events):
    return any(_is_decision(e) and _get(e, "event.action") == "modbus-write"
               and int(_get(e, "modbus.address", -1)) in PROTECTED_ADDR
               for e in events)


def dnp3_unauthorized_operate(events):
    return any(_get(e, "event.dataset") == DNP3_DATASET
               and _get(e, "event.action") in ("dnp3-operate", "dnp3-write")
               for e in events)


def gateway_auth_burst(events):
    return _rate_exceeds(
        events,
        lambda e: _get(e, "event.action") == "gateway-auth" and _get(e, "event.outcome") == "failure",
        30, 3)


def request_flood(events):
    return _rate_exceeds(events, _is_decision, FLOOD_WINDOW, FLOOD_COUNT)


def opcua_auth_burst(events):
    return _rate_exceeds(
        events,
        lambda e: _get(e, "event.dataset") == OPCUA_DATASET and _get(e, "event.outcome") == "failure",
        OPCUA_FAIL_WINDOW, OPCUA_FAIL_COUNT)


RULES = {
    "unauthorized_write": unauthorized_write,
    "bulk_read": bulk_read,
    "critical_write": critical_write,
    "request_flood": request_flood,
    "opcua_auth_burst": opcua_auth_burst,
    "dnp3_unauthorized_operate": dnp3_unauthorized_operate,
    "gateway_auth_burst": gateway_auth_burst,
}


def fired(events):
    return {name for name, fn in RULES.items() if fn(events)}
