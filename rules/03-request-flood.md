# 3 - Request flood

Summary: a source sends requests far faster than any legitimate client.

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 fuzz 500
```

## Data source
Level 3 gateway JSON log: many decision objects from one `source.ip` in a short
window.

Important: `fuzz` from an untrusted client does NOT exercise the gateway's write
rate limiter. That limiter only applies to writes the policy would otherwise
allow (a trusted console), so an untrusted flood is denied as `untrusted-ip` /
`out-of-range` and trips the `recon` quarantine instead. This rule therefore
keys on request *rate*, not on the rate-limiter, so it works regardless of who
the source is.

## Detection logic
Frequency rule: 20 or more decisions from the same `source.ip` within 5 seconds (tune
above the busiest legitimate client). Counts every decision, allowed or denied,
so it fires on raw volume. See rule 100103 and
`detections/sigma/modbus_request_flood.yml`.

## Example alert
TODO: capture the fired alert and screenshot.

## False positives
To document and tune:
- A tight but legitimate polling loop, or a burst after a client reconnects.
  Pick the rate that separates abuse from a busy-but-valid client and justify
  it against a captured baseline.

## MITRE ATT&CK for ICS
Inhibit Response Function: Denial of Service (T0814).

## Status
draft
