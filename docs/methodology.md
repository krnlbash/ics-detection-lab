# Methodology

How detections in this repo are developed and tested. The goal is that a
reviewer can read any rule, reproduce the attack, and understand both why it
fires and when it would mislead.

## The loop

1. **Generate the attack** against the simulated target using
   [modbus-mirage](https://github.com/krnlbash/modbus-mirage). Exact commands
   per attack class are in [`../attacks/README.md`](../attacks/README.md).
2. **Collect the telemetry** a defender would realistically have (see below).
3. **Write the detection** (Wazuh rule, and a Sigma equivalent where useful).
4. **Test the true positive**: confirm the rule fires on the attack, capture
   the alert (screenshot into `../screenshots/`).
5. **Test the false positive**: run benign traffic that resembles the attack
   (a legitimate bulk read, a normal poll loop) and confirm the rule does not
   fire, or document when it does and why.
6. **Tune** the threshold/condition and record the reasoning.
7. **Document** the detection using the template below and map it to MITRE
   ATT&CK for ICS.

## Data sources

| Source | What it gives | How to produce it |
|--------|---------------|-------------------|
| L3 gateway ECS log | decision + alert objects (`event.action`, `event.outcome`, `source.ip`, `modbus.function_code`, `modbus.address`, `modbus.quantity`, `modbus.reason`) | run `modbus_gateway_l3 ... | tee gateway.jsonl` (schema: modbus-mirage docs/telemetry.md) |
| `track_sim` console log | writes tagged with source IP | run `track_sim` and capture stdout |
| packet capture (optional) | raw Modbus TCP frames | `tshark -i lo -f "tcp port 15020" -w data/pcaps/sampleNN.pcap` |

Wazuh decodes the nested ECS JSON natively, so gateway fields are addressable
as `data.event.action`, `data.source.ip`, `data.modbus.reason`, and so on. That
makes the gateway log the easiest first data source.

## Offline logic check

Before porting a rule to a live SIEM, `tools/check_rules.py` runs the matching
logic of each rule against the fixtures in `data/logs/` and confirms every
attack fixture fires its own rule and the benign fixture fires nothing. It is a
fast smoke test of the logic, not a SIEM run; real validation is in Wazuh.

```bash
python tools/check_rules.py
```

## Detection writeup template

Each file in `../rules/` follows this shape:

```
# <N> - <name>

Summary: one line.

## Attack
The modbus-mirage command(s) that trigger it.

## Data source
Which log/field the rule reads.

## Detection logic
The rule, in plain words, then the committed rule file it maps to.

## Example alert
The fired alert (screenshot + the raw alert).

## False positives
Benign traffic that looks similar, what the rule does about it, and the
tuning decision. (This section is the point of the whole repo.)

## MITRE ATT&CK for ICS
Tactic / technique (ID).

## Status
draft | validated
```
