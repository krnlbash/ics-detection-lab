# 6 - DNP3 unauthenticated control

Summary: a DNP3 control command (DIRECT OPERATE or WRITE) reached the
outstation. Base DNP3, like Modbus TCP, has no authentication, so any master
that can reach the port can operate points. This is the DNP3 counterpart to the
Modbus unauthorized-write detection.

## Attack
```bash
./build/dnp3_toolkit 127.0.0.1 20000 operate 0 1234
./build/dnp3_toolkit 127.0.0.1 20000 write 1 7
```

## Data source
The DNP3 outstation's ECS log (dataset `dnp3.outstation`): a control command is
`event.action` of `dnp3-operate` or `dnp3-write`.

Note on Zeek: the lab's DNP3 application layer is simplified, so a full DNP3
network analyzer would not parse the control objects. The reliable source here
is the outstation log; a network rule would need a full-app-layer outstation.

## Detection logic
Alert on `event.dataset` = `dnp3.outstation` with `event.action` in
{`dnp3-operate`, `dnp3-write`}. See `detections/sigma/dnp3_unauthorized_operate.yml`
and `detections/wazuh/rules/dnp3_rules.xml` (rule 100106).

## Example alert
TODO: capture the fired alert and screenshot.

## False positives
To document and tune:
- The legitimate SCADA master issues control routinely. Allowlist its source,
  and alert on control from any other master. Reads/integrity polls are routine
  and are deliberately not alerted on (that is a tuning blind spot to note).

## MITRE ATT&CK for ICS
Impair Process Control: Unauthorized Command Message (T0855), Manipulation of
Control (T0831).

## Status
draft
