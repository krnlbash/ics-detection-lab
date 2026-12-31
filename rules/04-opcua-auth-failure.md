# 4 - OPC-UA authentication failure burst

Summary: repeated rejected OPC-UA sessions from one source, the signature of
anonymous probing or credential guessing against the authenticated OPC-UA
server. This is the OPC-UA counterpart to the Modbus detections and matches
modbus-mirage's OPC-UA target.

## Attack
```bash
./build/opcua_toolkit anon      # rejected: no credential
# repeated anon / bad-credential attempts from one source
```

## Data source
OPC-UA server audit log. The server must log rejected sessions with a source
and an `auth-failure` event. open62541's default logging is minimal, so this
rule assumes auth-failure logging is enabled or normalized into the
`auth-failure` event used by `data/logs/sample_opcua_auth_failure.jsonl`.

## Detection logic
Correlation: 5 or more `auth-failure` events from the same `source.ip` within 30
seconds. See `detections/sigma/modbus_opcua_auth_failure.yml`.

## Example alert
TODO: capture from a real OPC-UA audit log.

## False positives
To document and tune:
- A misconfigured but legitimate client retrying with a stale credential.
  Decide the retry rate that separates that from an attacker and justify it.

## MITRE ATT&CK for ICS
Lateral Movement: Valid Accounts (T0859), here as attempted/failed use.

## Status
draft
