# IoT Device Security Monitoring System

Passive, network-level monitoring for IoT devices. It captures traffic, learns what
"normal" looks like for each device type, and alerts when a device does something new:
contacts a new server, calls home on a timer (C2 beaconing), sends far too much data,
probes other machines, or when an unregistered device appears.

> **Idea:** you cannot install antivirus on a thermostat, so watch it from the network.

## Project outcomes: status

| Expected outcome | Status | Where |
|---|---|---|
| Network-level monitoring module (capture + analysis) | Done | `capture.py`, `flows.py` |
| Behavioral baseline per device type | Done | `baseline.py` |
| Detect new destinations, unauthorized attempts | Done | `check.py`, `detect.py` |
| Detect C2-style beaconing | Done | `beacon.py` |
| Detect abnormal traffic volume | Done | `volume.py` |
| Device inventory and risk scoring view | Done | `inventory.py`, `risk.py`, dashboard |
| Configurable alerting + central dashboard | Done | `alerts.py`, `dashboard.py`, `config/settings.yaml` |
| Isolation of the compromised device | Done (script only) | `isolate.py` |
| Measured accuracy | Done | `evaluate.py` |

## Architecture

```
 pcap / live sniff -> capture -> flows -> inventory -> baseline (learn on a clean day)
                                              |
 new capture -> flows -> inventory -> DETECT: new destination | beaconing | volume | probes | unregistered
                                              |
                          findings -> risk score per device (0-100)
                                              |
                  alerts (console / file / webhook / email)   dashboard.html   isolate script
```

| File | Job |
|---|---|
| `config/devices.yaml` | Asset register: MAC -> name, type, role |
| `config/settings.yaml` | **All thresholds, risk weights, alert rules** (edit this, not the code) |
| `iotmon/simulator.py` | Synthetic smart-office pcaps with five optional attacks + ground-truth labels |
| `iotmon/beacon.py` | Regular timing to a never-seen destination = beacon (jitter tolerant) |
| `iotmon/volume.py` | Per-5-minute traffic vs the baseline limit |
| `iotmon/detect.py` | Runs all detectors, merges them into clean "findings" |
| `iotmon/risk.py` | Four signals + correlation bonus -> score 0-100 -> low/medium/high/critical |
| `iotmon/alerts.py` | Severity filter, de-duplication, per-channel rules; never leaks one channel's failure into another |
| `iotmon/dashboard.py` | One self-contained HTML page (no server needed) |
| `iotmon/isolate.py` | Writes a quarantine script for a human to run. It never changes the network itself |
| `iotmon/monitor.py` | Whole pipeline for one pcap, or watch a folder for new ones |
| `iotmon/evaluate.py` | Recall, precision, false alarms, time to detect |
| `iotmon/zeek.py` | Reads Zeek `conn.log` / IoT-23 `conn.log.labeled` into the same flows |
| `iotmon/iot23.py` | Runs the monitor on real labelled IoT-23 captures and scores it against the labels |
| `iotmon/vuln.py` + `config/vuln_rules.yaml` | Rule-based vulnerability / exposure analysis |
| `iotmon/frameworks.py` | NIST CSF 2.0, NIST IR 8259A and ISO 27001:2022 controls mapped to findings and rules |
| `tools/make_zeek_sample.py` | Synthetic IoT-23-format test files (to try the pipeline before downloading) |

## Quick start

```
pip install -r requirements.txt
python demo.py            # about 40 seconds; builds data/dashboard.html
python demo.py --full     # also measures accuracy
python -m pytest -q       # 108 tests (about 4 minutes; add -k "zeek or vuln or iot23" for the fast ones)
```

Open `data/dashboard.html` in a browser, or run `python -m iotmon serve` and visit http://localhost:8000/dashboard.html.

## Commands

```
python -m iotmon simulate --out data/train.pcap --hours 24
python -m iotmon learn data/train.pcap --out data/baseline.json
python -m iotmon simulate --out data/test.pcap --hours 6 --start-hour 24 --attack-at 1 --attacks beacon,exfil,rogue --seed 7
python -m iotmon detect data/test.pcap --dashboard data/dashboard.html
python -m iotmon watch --dir data/incoming --dashboard data/dashboard.html     # keeps running
python -m iotmon evaluate
python -m iotmon isolate thermostat-07            # writes data/quarantine/quarantine_thermostat-07.sh
python -m iotmon release thermostat-07
python -m iotmon quarantined
```

Attacks you can simulate: `beacon`, `beacon_slow`, `exfil`, `rogue`, `inbound`
(and, with `--config config/devices_fleet.yaml`: `mirai`, `camera_rce`, `printer_pivot`, `ddos_bot`).

### Harder tests and the bigger network

```
python -m iotmon evasion               # attacker who hides: jitter, slow call-backs, known servers, small uploads (~5 min)
python -m iotmon fleet                 # 20 devices, 9 attacks, timings, data/fleet/dashboard.html (~3 min)
python -m iotmon fleet --evaluate      # plus recall / precision / false alarms on the fleet (several more minutes)
```

Every finding is tagged with a MITRE ATT&CK technique (`iotmon/mitre.py`), shown in alerts and on the dashboard.

## Alert channels

Edit `config/settings.yaml`. Console and file are on by default. To turn on a Slack/Teams/Discord
webhook set `enabled: true` and `url`. For email set the SMTP host and export the credentials as
environment variables (`IOTMON_SMTP_USER`, `IOTMON_SMTP_PASS`); passwords never go in the file.

## Results (simulated lab, fixed seeds)

* Clean traffic: **0 false alarms** in 18 hours of tests.
* 5 of 5 attack types detected (recall 100%), precision 100%.
* Time to detect (capture time): new inbound/exfil/rogue within about a minute, C2 beacon in about
  25 minutes (it needs 6 repeats before it is certain), low-and-slow beacon in about 50 minutes.
* Compromised thermostat scores 100 (critical); camera exfiltration 75 (high); unregistered device 70 (high).

## Honest limitations

* Traffic is simulated; validate on real or public captures before trusting the numbers.
* Destinations are matched by IP. Cloud services change IPs, so production systems baseline on DNS names.
* A beacon needs several repeats before it is certain, so a brand-new beacon is first caught by the
  new-destination check, then confirmed by the beacon detector.
* A legitimate new periodic service (for example a new cloud firmware check) will look like a beacon until
  you retrain the baseline.
* Training on already-compromised traffic poisons the baseline.
* The isolation step only writes a script; running it is a human decision (the device might be a door lock).


## Real data: the IoT-23 dataset

The simulator proves the logic; **IoT-23** (Stratosphere Lab) shows it on real device traffic with ground-truth labels.
Each capture has a Zeek `conn.log.labeled` file; every line is labelled Benign or Malicious (C&C, PartOfAHorizontalPortScan, ...).

**1. Download only the labelled flow file** (not the pcap) from <https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/>:
open a capture folder, then its `bro` folder, and save `conn.log.labeled`. Suggested set:

| Role | Captures |
|---|---|
| Benign, real devices | `CTU-Honeypot-Capture-4-1` (Philips Hue), `5-1` (Amazon Echo), `7-1` (Somfy lock) |
| Malicious | `CTU-IoT-Malware-Capture-34-1` and `44-1` (Mirai), `20-1` (Torii), and others that are small enough. Skip `39-1` (10 GB). |

**2. Put each file in its own folder, named after the capture:**
```
data/iot23/CTU-Honeypot-Capture-5-1/conn.log.labeled
data/iot23/CTU-IoT-Malware-Capture-34-1/conn.log.labeled
```
(`.../bro/conn.log.labeled` also works.)

**3. Run:**
```
python -m iotmon iot23 data/iot23                      # all captures
python -m iotmon iot23 data/iot23 --capture CTU-IoT-Malware-Capture-34-1 --max-flows 500000
python -m iotmon vuln data/iot23/CTU-IoT-Malware-Capture-34-1/conn.log.labeled
```
Results: a table in the terminal, `data/iot23_out/iot23_results.json`, and one dashboard per capture in `data/iot23_out/dashboards/`.

**Before you download anything**, test the pipeline on a tiny synthetic file in the same format:
```
python tools/make_zeek_sample.py data/iot23_sample
python -m iotmon iot23 data/iot23_sample
```
(`SAMPLE-*` results only prove the code runs. Never report them.)

### How the real-data evaluation works
1. `iotmon/zeek.py` streams the file into the same `Flow` objects the pcap code uses (IPv4 only; MACs are derived from IPs).
2. The monitored device is the private IP that starts the most conversations; other private IPs are registered as infrastructure.
3. Time is split: the first 50 % trains the baseline from flows labelled **Benign**; the rest is the test. If a capture has almost no benign traffic, the baseline is a documented **cold start** (nothing known as normal; behaviour rules and scan/beacon logic still run).
4. Scoring is at flow level against the labels: a malicious flow is detected when a finding about that device covers it (same server, inside the finding's time span). Reported per capture: flagged?, risk score, precision, recall, F1, time to detect, alerts on benign traffic per day.

Honest limits (put these in the report): one device per capture, lab-recorded traffic, exact-IP destination matching (cloud services that rotate IPs raise false alarms), no packet payloads, and the numbers depend on which captures you choose.

## Rule-based vulnerability analysis

`config/vuln_rules.yaml` holds 13 rules (Telnet/SSH/SMB exposed, clear-text HTTP/FTP/MQTT, UPnP, Mirai-style Telnet scanning, IRC C&C, horizontal port scans, ...).
`iotmon/vuln.py` summarises each device's traffic into services and fires every rule that matches. Each hit has evidence, a fix, ATT&CK ids and NIST/ISO control ids.
Add or tune a rule by editing the YAML; no code changes. The dashboard has a **Vulnerabilities** page, and `python -m iotmon detect ...` prints the hits too.

Passive limit: flows show exposure and behaviour. They cannot confirm a default password or an unpatched firmware, so hits are *indicators to verify*.

## MITRE ATT&CK + NIST + ISO

`iotmon/frameworks.py` maps every finding kind and every rule to:
* **MITRE ATT&CK** (technique and tactic; `mitre.py`),
* **NIST CSF 2.0** subcategories (Identify / Protect / Detect / Respond) and the **NIST IR 8259A** IoT device baseline,
* **ISO/IEC 27001:2022 Annex A** controls.

The dashboard **Frameworks** page lists all controls, what this monitor does for each (Implemented / Partial / Not covered), and how many findings and rule hits in the loaded capture relate to it.
The mapping is a judgement, not a compliance claim; check control wording against the official standards before quoting it.

## Dashboard additions
* Vulnerabilities and Frameworks pages; ATT&CK techniques table; NIST/ISO controls inside every finding.
* **Replay bar** on Findings: drag or press Play to watch findings appear over the capture timeline.
* **Click-through:** KPI cards open their page; an ATT&CK tactic opens Findings filtered to it.
* **Mark as reviewed** on findings (remembered in the browser; nothing is sent anywhere).
* Evaluation panel on the Overview for IoT-23 runs.

### Tuning for real internet traffic (profiles)

The first run on IoT-23 showed false alarms on benign devices: cloud, CDN and NTP-pool servers rotate, so exact-IP
matching treated every new server as suspicious. `python -m iotmon iot23 --profile original` reproduces that first
version; the default `--profile tuned` adds, from `config/iot23.yaml`:

* generalised destinations (same /16 on the same service, or a "fan-out" service such as NTP/cloud HTTPS that the device
  used with 5+ servers in training) -- the beacon detector still uses exact matching;
* a scan needs >= 30% unanswered attempts; a rhythm needs a normal interval >= 5 s; a volume spike needs >= 30 connections;
* VR-10 needs >= 70% of the connections on that service to go unanswered;
* captures whose test half has no attack flows are reported "not evaluable" and are left out of the detection score.

Limitation to state in the viva: these settings were chosen after looking at the same captures they are scored on, so the
tuned numbers are optimistic. Validate on captures not used for tuning. A fan-out service also hides new servers on that
service, so an attacker using HTTPS to a new server is less visible in tuned mode.

### Browser console (no command line needed after the first start)

```
python -m iotmon console            # opens http://localhost:8765
```

One page with three steps: (1) pick the dataset folder and the captures (or create synthetic sample data to try it),
(2) choose Tuned, Original or Both and press **Run evaluation** (live progress log), (3) read the results table, the
**Before / after** comparison and open each capture's dashboard. Results go to `data/console_out/<profile>/`.
It uses only the standard library, listens on 127.0.0.1 only, makes no outside connections, refuses requests that do
not come from this computer, and reads only the dataset folder you give it. Stop it with Ctrl+C.
