# 1 - Unauthorized write

Summary: an unauthenticated/untrusted client issues a Modbus write (track
spoof, IFF flip, kill, or ghost) that no legitimate client should be allowed to
send.

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 spoof-iff 1 1
./build/modbus_toolkit 127.0.0.1 15022 kill-track 0
./build/modbus_toolkit 127.0.0.1 15022 ghost-track 3
```

## Data source
Level 3 gateway JSON log. A denied write appears as a decision object with
`event.outcome` of `failure` and `modbus.reason` of `untrusted-ip`. (On the raw `track_sim` log the
same event is a `WRITE from <ip>` line, used when there is no gateway.)

## Detection logic
Alert on any write function code (5, 6, 15, 16) from a source that is not the
trusted console, i.e. a gateway decision whose `event.action` is
`modbus-write` and `modbus.reason` is `untrusted-ip`. Maps to `detections/wazuh/rules/modbus_rules.xml`
(rule 100101) and `detections/sigma/modbus_unauthorized_write.yml`.

## Example alert
TODO: capture the fired Wazuh alert + screenshot into `../screenshots/`.

## False positives
To document and tune:
- A legitimate write from the trusted console must NOT alert. Confirm with a
  `--bind-ip 127.0.0.2` write.
- Consider: a console whose IP changed, a maintenance window. How would the
  rule behave, and should it?

## MITRE ATT&CK for ICS
Impair Process Control: Unauthorized Command Message (T0855), Modify Parameter
(T0836).

## Status
draft
