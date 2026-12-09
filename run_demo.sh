#!/usr/bin/env bash
# One-command demo of Phase 1: train a baseline, then catch a compromised thermostat.
set -e
python -m iotmon simulate --out data/train.pcap --hours 24
python -m iotmon inventory data/train.pcap
python -m iotmon learn data/train.pcap --out data/baseline.json
python -m iotmon simulate --out data/test_clean.pcap  --hours 6 --start-hour 24 --seed 7
python -m iotmon simulate --out data/test_attack.pcap --hours 6 --start-hour 24 --attack-at 2 --seed 7
echo "=== clean traffic ==="; python -m iotmon check data/test_clean.pcap
echo "=== compromised thermostat ==="; python -m iotmon check data/test_attack.pcap || true
