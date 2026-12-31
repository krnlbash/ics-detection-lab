# 2 - Enumeration (bulk read)

Summary: a client reads whole blocks of the register/coil map, the signature of
enumeration. A normal poll reads a few named points; enumeration pulls
everything.

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 enumerate
```

## Data source
Level 3 gateway JSON log. Through the gateway, `enumerate` is only a handful of
requests, because the toolkit reads in large blocks: 32 coils, 100 + 28 holding
registers, 16 input registers. So the useful signal is not request *count*, it
is that a single read carries a large `modbus.quantity`.

## Detection logic
Alert on a read (`event.action` = `modbus-read`) whose `modbus.quantity` is a whole block (>= 10).
See `detections/wazuh/rules/modbus_rules.xml` (rule 100102) and
`detections/sigma/modbus_register_scan.yml`.

Note on `probe-acl`: its reconnaissance is a spread of denied *writes*, so it is
caught by rule 1 (unauthorized write) and corroborated by the gateway's own
`recon` alert (rule 100104), not by this rule.

## Example alert
TODO: capture the fired Wazuh alert and screenshot into `../screenshots/`.

## False positives
To document and tune:
- A legitimate HMI or historian doing a block read at startup looks identical.
  Decide the honest separator: allowlist known pollers, raise the `modbus.quantity`
  threshold to above the largest legitimate read, or require repetition.
- State the threshold you picked and why.

## MITRE ATT&CK for ICS
Discovery: Remote System Discovery (T0846) (also Point and Tag Identification,
T0861, for enumerating named points).

## Status
draft
