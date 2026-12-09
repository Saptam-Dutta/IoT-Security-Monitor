"""One-command demo of the whole project (works on Windows, Mac and Linux).

    python demo.py          # about 40 seconds
    python demo.py --full   # also runs the accuracy evaluation (about 1 more minute)

It trains on a clean day, shows that normal traffic is quiet, then replays a
6-hour capture containing five attacks and shows the alerts, the risk ranking
and the dashboard (data/dashboard.html).
"""
import sys
from pathlib import Path

from iotmon.cli import main

ALL_ATTACKS = "beacon,beacon_slow,exfil,rogue,inbound"


def step(title, argv):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}", flush=True)
    try:
        main(argv)
    except SystemExit as e:          # `detect` exits 1 when it finds serious problems; that is expected
        if e.code not in (0, 1, None):
            raise


if __name__ == "__main__":
    Path("data").mkdir(exist_ok=True)
    step("1. Simulate 24 hours of normal smart-office traffic", ["simulate", "--out", "data/train.pcap", "--hours", "24"])
    step("2. Learn what normal looks like, per device type", ["learn", "data/train.pcap", "--out", "data/baseline.json"])
    step("3. Next 6 hours, nothing wrong: expect ZERO findings",
         ["simulate", "--out", "data/test_clean.pcap", "--hours", "6", "--start-hour", "24", "--seed", "7"])
    step("   ...analysing clean traffic", ["detect", "data/test_clean.pcap", "--no-alerts"])
    step("4. Same 6 hours, but five attacks are hidden in the traffic",
         ["simulate", "--out", "data/test_attack.pcap", "--hours", "6", "--start-hour", "24", "--attack-at", "1",
          "--attacks", ALL_ATTACKS, "--seed", "7"])
    step("5. Detect, score, alert, auto-quarantine score-100 devices and build the dashboard",
         ["detect", "data/test_attack.pcap", "--dashboard", "data/dashboard.html"])
    step("6. Devices quarantined automatically (risk score 100); scripts are in data/quarantine/", ["quarantined"])
    if "--full" in sys.argv:
        step("7. Measure accuracy against ground truth", ["evaluate", "--workdir", "data/eval", "--out", "data/evaluation.json"])
    print("\nDONE. Open data/dashboard.html in your browser (or run: python -m iotmon serve).")
