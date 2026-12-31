# ics-detection-lab

[![detections](https://github.com/krnlbash/ics-detection-lab/actions/workflows/detections.yml/badge.svg)](https://github.com/krnlbash/ics-detection-lab/actions/workflows/detections.yml)

Detection engineering for industrial control system (ICS) protocols. This repo
holds detection rules for attacks against Modbus TCP (plus OPC-UA and DNP3), developed and
tested against a simulated target. Every detection is documented with the attack
that triggers it, the alert it produces, a false-positive analysis, and a MITRE
ATT&CK for ICS mapping.

Attacks are generated with
[modbus-mirage](https://github.com/krnlbash/modbus-mirage), a companion Modbus
TCP attack/defense lab. This repo is the detection half of that loop: given the
telemetry a defender would actually have, can we catch the attack and explain
why the rule fires, and when it should not?

> Lab project, simulator only. Nothing here is run against real ICS/OT
> infrastructure.

## Detections

| # | Detection | Attack it catches | MITRE ATT&CK for ICS |
|---|-----------|-------------------|----------------------|
| 1 | Unauthorized write | spoof-iff / spoof-track / kill-track / ghost-track | Unauthorized Command Message (T0855), Modify Parameter (T0836) |
| 2 | Bulk read (enumeration) | enumerate | Remote System Discovery (T0846) |
| 3 | Request flood | fuzz / rapid requests | Denial of Service (T0814) |
| 4 | Critical register/coil write | set-mode / lockout / silence-alarm | Change Operating Mode (T0858), Alarm Suppression (T0878), Denial of View (T0815) |
| 5 | OPC-UA auth failure burst | repeated anonymous / bad-credential OPC-UA sessions | Valid Accounts (T0859, attempted) |
| 6 | DNP3 unauthenticated control | DNP3 operate / write | Unauthorized Command Message (T0855), Manipulation of Control (T0831) |
| 7 | L4 auth failure burst | PSK key guessing at the Level 4 gateway | Valid Accounts (T0859, attempted) |
| 8 | Behavioral: novel write | a source writes a point it never wrote before | Modify Parameter (T0836), behavioral |

Each detection is written for two places: a **gateway-log rule** (Wazuh XML and
a vendor-neutral Sigma rule) and, for the Modbus ones, a **network rule** for
Zeek that reads the traffic directly. Per-detection writeups are in
[`rules/`](rules/); rule sources are in [`detections/`](detections/).

## Data sources

- **Network traffic** via Zeek's Modbus analyzer ([`detections/zeek/`](detections/zeek/)): the sensor view, needs no logs from the target.
- **Gateway ECS log** from modbus-mirage's Level 3 gateway: Elastic Common Schema JSON, one object per request decision and per alert (schema: modbus-mirage `docs/telemetry.md`).
- `track_sim` write log, and optionally a packet capture.

How the data is produced and how a detection is developed and tested is in
[`docs/methodology.md`](docs/methodology.md). Attack commands are in
[`attacks/README.md`](attacks/README.md).

## Testing and metrics

The detection logic is checked offline before it goes near a SIEM: a labeled
dataset ([`dataset/`](dataset/)) drives a reference implementation
([`tools/detect.py`](tools/detect.py)), and a pytest suite asserts each sample
fires exactly its own rule. CI (`detections` workflow) also validates every
Sigma rule and converts the simple ones to Splunk to prove portability.

```bash
python tools/check_rules.py     # fire table + precision/recall
python -m pytest tests/ -q      # assertions
```

Precision/recall and threshold reasoning: [`docs/metrics.md`](docs/metrics.md).
Technique coverage and a MITRE ATT&CK for ICS Navigator layer:
[`coverage/`](coverage/).

## Layout

```
ics-detection-lab/
  attacks/        how each attack is generated with modbus-mirage
  data/logs/      labeled sample logs (gateway JSON format)
  dataset/        labels for the samples
  detections/
    wazuh/        Wazuh decoders + rules
    sigma/        vendor-neutral Sigma rules (incl. correlation rules)
    zeek/         network detection from Modbus traffic
  rules/          one writeup per detection (attack, logic, FPs, MITRE)
  tools/          reference logic + offline checker/metrics
  tests/          pytest logic tests
  coverage/       coverage matrix + ATT&CK Navigator layer
  docs/           methodology, metrics
  screenshots/    alert evidence
```

## Status

Work in progress. The rule logic is tested offline and Sigma is CI-validated;
live Wazuh/Zeek validation, tuned thresholds and alert screenshots land as each
rule is confirmed. Each rule's `rules/` writeup carries its own status.
