# 5 - Critical register/coil write

Summary: a write targets a protected address that changes the operating mode or
suppresses control and alerting, rather than routine track data.

## Attack
```bash
./build/modbus_toolkit 127.0.0.1 15022 set-mode 0        # force SYSTEM_MODE standby
./build/modbus_toolkit 127.0.0.1 15022 lockout 1         # engage OPERATOR_LOCKOUT
./build/modbus_toolkit 127.0.0.1 15022 silence-alarm 1   # silence the alarm
```

## Data source
Level 3 gateway JSON log. The gateway protects these addresses, so a write to
them is denied (`out-of-range` from the trusted console, `untrusted-ip` from
anyone else). Either way the signal is: a write function code aimed at
SYSTEM_MODE (100), WATCHDOG (101), OPERATOR_LOCKOUT (16) or ALARM_SILENCED (17).

## Detection logic
Alert on a write (`event.action` = `modbus-write`) whose `modbus.address` is a protected address. See
`detections/wazuh/rules/modbus_rules.xml` (rule 100105),
`detections/sigma/modbus_critical_write.yml`, and the `Critical_Write` notice in
`detections/zeek/modbus-mirage.zeek`.

## Example alert
TODO: capture the fired alert and screenshot.

## False positives
To document and tune:
- A genuine commissioning or maintenance action does change SYSTEM_MODE. Decide
  whether to allowlist a maintenance window or the engineering workstation, and
  justify it.

## MITRE ATT&CK for ICS
Impair Process Control: Change Operating Mode (T0858). Inhibit Response
Function: Alarm Suppression (T0878), Denial of View (T0815).

## Status
draft
