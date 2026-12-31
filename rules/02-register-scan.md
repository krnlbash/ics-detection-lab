# 2 - Register scan

Summary: a single source reads across many coils/registers (or probes the
write-policy boundary) in a short window, the signature of enumeration or
access-control reconnaissance.

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 enumerate
./build/modbus_toolkit 127.0.0.1 15022 probe-acl
```

## Data source
Level 3 gateway JSON log: a burst of decision objects from one `src`, across
many distinct `addr` values (and, for probe-acl, repeated `DENY`s).

## Detection logic
Frequency rule: N or more requests from the same `data.src` within T seconds
(tune N/T to sit above normal polling). A variant keys on distinct `addr`
breadth rather than raw count. Maps to rule 100102 and
`detections/sigma/modbus_register_scan.yml`.

## Example alert
TODO: screenshot + raw alert.

## False positives
TODO (own this section):
- A legitimate HMI/operator doing a one-off full read looks identical to a
  scan. This is the hardest FP in the repo. Options to discuss: baseline the
  normal read rate, allowlist known poller IPs, key on denied/anomalous reads
  only, or require breadth AND rate.

## MITRE ATT&CK for ICS
Discovery: Remote System Discovery (T0846) (also Point and Tag Identification
T0861 for enumeration of named points).

## Status
draft
