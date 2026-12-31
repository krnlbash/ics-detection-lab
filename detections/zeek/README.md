# Zeek network detections

Detection from the traffic itself, using Zeek's built-in Modbus analyzer. This
is the sensor's view: it needs no logs from the target or the gateway, only a
span/tap or a capture file.

`modbus-mirage.zeek` raises three notices:

| Notice | Catches |
|--------|---------|
| `ModbusMirage::Unauthorized_Write` | a write from a host not in `trusted_write_hosts` |
| `ModbusMirage::Bulk_Read` | a read with `quantity >= bulk_read_threshold` (enumeration) |
| `ModbusMirage::Request_Flood` | `flood_threshold` requests from one source within `flood_interval` |

Thresholds and the trusted-host set are `&redef`-able at the top of the script.

## Capture traffic (on the lab host)

Run the attacks (see `../../attacks/README.md`) while capturing. The lab uses
port 15020 (and 15021/15022 through the gateways):

```bash
sudo tcpdump -i lo -w ../../data/pcaps/sample_attacks.pcap 'tcp portrange 15020-15022'
```

## Run the detection

```bash
zeek -r ../../data/pcaps/sample_attacks.pcap modbus-mirage.zeek
cat notice.log
```

## Status

Draft. The Modbus event signatures follow the Zeek documentation; confirm them
against your installed Zeek version (`zeek --version`) and tune the thresholds
against a captured baseline. Capture a pcap and record the resulting
`notice.log` as evidence.
