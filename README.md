# ics-detection-lab

Detection engineering for industrial control system (ICS) protocols. This repo
holds detection rules for attacks against Modbus TCP (and, over time, other OT
protocols), developed and tested against a simulated target. Every detection is
documented with the attack that triggers it, the alert it produces, a
false-positive analysis, and a MITRE ATT&CK for ICS mapping.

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
| 1 | Unauthorized write | track spoof / kill / ghost | Unauthorized Command Message (T0855), Modify Parameter (T0836) |
| 2 | Register scan | enumerate / probe-acl | Remote System Discovery (T0846) |
| 3 | Request flood | fuzz / rapid writes | Denial of Service (T0814) |

Per-detection writeups are in [`rules/`](rules/). Rule sources are in
[`detections/`](detections/).

## Data sources

- Structured JSON logs from modbus-mirage's Level 3 gateway (one object per
  request decision and per alert)
- `track_sim` write log (each write tagged with its source IP)
- Optional: packet capture read with a Modbus dissector

How the data is produced and how each detection is developed and tested is in
[`docs/methodology.md`](docs/methodology.md). The exact attack commands are in
[`attacks/README.md`](attacks/README.md).

## Tooling

Rules are authored for **Wazuh** (readable XML, committed here) and, where
useful, also as vendor-neutral **Sigma** rules. Which SIEM a rule was validated
in is noted in its writeup, not in a file or repo name.

## Layout

```
ics-detection-lab/
  attacks/        how each attack is generated with modbus-mirage
  data/           sample captured logs and pcaps
  detections/
    wazuh/        Wazuh decoders + rules
    sigma/        vendor-neutral Sigma rules
  rules/          one writeup per detection (attack, logic, alert, FPs, MITRE)
  screenshots/    alert evidence
  docs/           methodology
```

## Status

Work in progress. Detections are being built and tuned; validated thresholds
and alert screenshots land as each rule is confirmed. The CV line for this work
goes on paper only once the alerts actually fire.
