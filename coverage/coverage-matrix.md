# Detection coverage matrix

Each modbus-mirage attack, the technique it illustrates, and the detections that
catch it from each data source. "Tested" means the logic is exercised by the
labeled fixtures via `tools/check_rules.py` and the pytest suite; live SIEM
validation is tracked per rule in `../rules/`.

| Attack | MITRE ATT&CK for ICS | Gateway-log rule | Network rule (Zeek) | Tested (fixtures) |
|--------|----------------------|------------------|---------------------|-------------------|
| spoof-iff / spoof-track / kill-track / ghost-track | Unauthorized Command Message (T0855), Modify Parameter (T0836) | `modbus_unauthorized_write` (Wazuh 100101 / Sigma) | `Unauthorized_Write` | yes |
| enumerate | Remote System Discovery (T0846), Point and Tag Identification (T0861) | `modbus_bulk_read` (Wazuh 100102 / Sigma) | `Bulk_Read` | yes |
| fuzz / rapid requests | Denial of Service (T0814) | `modbus_request_flood` (Wazuh 100103 / Sigma correlation) | `Request_Flood` | yes |
| set-mode / lockout / silence-alarm (write to protected reg/coil) | Change Operating Mode (T0858), Alarm Suppression (T0878), Denial of View (T0815) | `modbus_critical_write` (Wazuh 100105 / Sigma) | `Critical_Write` | yes |
| OPC-UA anonymous / bad-credential attempts | Valid Accounts (T0859, attempted) | `modbus_opcua_auth_failure` (Sigma correlation) | n/a (needs OPC-UA audit log) | yes |
| DNP3 operate / write (unauthenticated control) | Unauthorized Command Message (T0855), Manipulation of Control (T0831) | `dnp3_unauthorized_operate` (Wazuh 100106 / Sigma) | n/a (simplified DNP3 app layer) | yes |
| L4 PSK key guessing (auth failure burst) | Valid Accounts (T0859, attempted) | `modbus_auth_failure_burst` (Wazuh 100107 / Sigma) | n/a (gateway log) | yes |
| Novel write (behavioral / new-terms) | Modify Parameter (T0836), detected behaviorally | `tools/behavioral.py` (Elastic new_terms / Wazuh CDB) | n/a | yes |

Data sources: the gateway-log rules read modbus-mirage's Level 3 gateway JSON;
the Zeek rules read the traffic directly. The two are complementary: app logs
need the gateway, the network sensor does not.

A MITRE ATT&CK for ICS Navigator layer of this coverage is in
`attack-navigator-layer.json` (open it at https://mitre-attack.github.io/attack-navigator/).
