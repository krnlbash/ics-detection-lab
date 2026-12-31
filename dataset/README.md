# Labeled dataset

Small, synthetic, labeled samples for developing and testing the detections
offline. Each file in `../data/logs/` is one sample; `labels.json` records which
detection it should fire (`benign` means none).

These are hand-built fixtures in the gateway's JSON format, not captured
traffic. They make the logic reproducible in CI. Replace or extend them with
real captures from your Wazuh/Zeek runs; the tests and metrics pick up any new
file listed in `labels.json` automatically.
