# 7 - Level 4 auth failure burst

Summary: repeated failed Level 4 PSK handshakes from one source, the signature
of key guessing against the authenticated gateway.

## Attack
```bash
# repeated attempts without the key (or with a wrong key) from one source
./build/modbus_toolkit 127.0.0.1 15023 enumerate        # no key -> auth failure
./build/modbus_toolkit --l4-key wrong 127.0.0.1 15023 enumerate
```

## Data source
Level 4 gateway ECS log: an auth failure is `event.action` = `gateway-auth`
with `event.outcome` = `failure`.

## Detection logic
Correlation: 3 or more auth failures from the same `source.ip` within 30
seconds. See `detections/sigma/modbus_auth_failure_burst.yml` and Wazuh rules
100108/100107.

## Example alert
TODO: capture the fired alert and screenshot.

## False positives
To document and tune:
- A misconfigured legitimate client with the wrong key will fail repeatedly.
  Separate that from guessing by rate and by whether it ever succeeds.

## MITRE ATT&CK for ICS
Lateral Movement: Valid Accounts (T0859), here as attempted/failed use.

## Status
draft
