# Generating the attacks

Every detection in this repo is driven by a real attack from
[modbus-mirage](https://github.com/krnlbash/modbus-mirage). Build that project
first (see its README), then start the target and, for the richest telemetry,
the Level 3 gateway so its JSON decisions are captured:

```bash
# target PLC
./build/track_sim 127.0.0.1 15020 | tee data/logs/track_sim.log

# detection gateway in front of it, JSON log captured for the SIEM
./build/modbus_gateway_l3 127.0.0.1 15022 127.0.0.1 15020 | tee data/logs/gateway.jsonl
```

Point the toolkit at the gateway (`15022`) so each attempt is logged as a JSON
decision.

## Attack classes and commands

| Detection | modbus-mirage command |
|-----------|-----------------------|
| Unauthorized write | `./build/modbus_toolkit 127.0.0.1 15022 spoof-iff 1 1` |
|                    | `./build/modbus_toolkit 127.0.0.1 15022 kill-track 0` |
|                    | `./build/modbus_toolkit 127.0.0.1 15022 ghost-track 3` |
| Register scan | `./build/modbus_toolkit 127.0.0.1 15022 enumerate` |
|               | `./build/modbus_toolkit 127.0.0.1 15022 probe-acl` |
| Request flood | `./build/modbus_toolkit 127.0.0.1 15022 fuzz 500` |

## Benign traffic (for false-positive testing)

You also need traffic that looks like an attack but is not. Ideas to implement
and capture alongside the attacks:

- a legitimate operator reading all registers once (looks like a scan)
- a steady polling loop at a normal interval (looks like a mild flood)
- a single authorized write from the trusted console (must NOT alert)

Capture each into `../data/logs/` with a clear filename so a rule can be tested
against both the attack and its benign look-alike.
