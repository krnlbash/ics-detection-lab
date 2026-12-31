# 3 - Request flood

Summary: a source sends requests far faster than any legitimate client,
degrading the target (and, in this lab, exercising the gateway's rate limiter).

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 fuzz 500
```

## Data source
Level 3 gateway JSON log: a high rate of decision objects from one `src`,
including `reason = rate-limited` and `type = rate_limit` alert objects once the
gateway's token bucket drains.

## Detection logic
Frequency rule with a higher threshold than the scan rule: M or more requests
from the same `data.src` within a short timeframe. Can also fire directly on the
gateway's own `data.type = rate_limit` alert as a corroborating signal. Maps to
rule 100103 and `detections/sigma/modbus_request_flood.yml`.

## Example alert
TODO: screenshot + raw alert.

## False positives
TODO (own this section):
- A tight but legitimate polling loop, or a burst after reconnect. Decide the
  rate that separates abuse from a busy-but-valid client, and justify it.

## MITRE ATT&CK for ICS
Inhibit Response Function: Denial of Service (T0814).

## Status
draft
