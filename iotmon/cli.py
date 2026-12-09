"""Command line entry point:  python -m iotmon <command> ...

Phase 1 commands : simulate  capture  flows  inventory  learn  check
Phase 2 commands : detect  watch  evaluate  isolate  release  quarantined  serve
Real data       : iot23 (evaluate on the labelled IoT-23 dataset)   vuln (rule-based vulnerability analysis)
"""
import argparse
import csv
import functools
import json
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .alerts import AlertManager
from .baseline import Baseline, learn
from .capture import live_capture
from .check import find_deviations
from .config import load_config
from .detect import SEV_RANK, fmt_time
from .evaluate import evaluate, format_report
from . import iot23
from .dashboard import write_dashboard
from .frameworks import controls_for_ids
from .vuln import analyse as analyse_vulns
from . import evasion, fleet
from .flows import flows_from_pcap, iter_csv_rows
from .inventory import build_inventory
from .isolate import load_state, quarantine, release
from .mitre import techniques_for
from .monitor import analyze_capture, watch_directory
from .settings import load_settings
from .simulator import ALL_ATTACKS, simulate


# ------------------------------------------------------------------ Phase 1
def cmd_simulate(a):
    attacks = a.attacks.split(",") if a.attacks else None
    r = simulate(a.out, a.hours, a.start_hour, a.attack_at, a.seed, a.config, attacks)
    print(f"wrote {r['packets']:,} packets -> {r['path']}")
    if r["labels"]:
        print(f"ground-truth labels -> {a.out.rsplit('.', 1)[0]}.labels.json "
              f"({', '.join(l['attack'] for l in r['labels'])})")


def cmd_capture(a):
    n = live_capture(a.iface, a.out, a.duration)
    print(f"captured {n:,} packets -> {a.out}")


def cmd_flows(a):
    flows = flows_from_pcap(a.pcap)
    print(f"{len(flows):,} flows")
    if a.csv:
        rows = list(iter_csv_rows(flows))
        with open(a.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"wrote {a.csv}")
    else:
        for f in flows[: a.head]:
            print(f"{f.start:.0f} {f.proto} {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port} "
                  f"fwd={f.bytes_fwd}B rev={f.bytes_rev}B answered={f.answered}")


def cmd_inventory(a):
    cfg = load_config(a.config)
    inv = build_inventory(flows_from_pcap(a.pcap), cfg)
    print(f"{'NAME':<20}{'IP':<12}{'TYPE':<15}{'ROLE':<15}{'VENDOR':<22}{'MANAGED':<8}{'OUT/IN':<11}{'INTERNET PEERS'}")
    for d in sorted(inv.values(), key=lambda d: (d.role, d.ip)):
        print(f"{d.name:<20}{d.ip:<12}{d.type:<15}{d.role:<15}{d.vendor[:20]:<22}{str(d.managed):<8}"
              f"{d.flows_out}/{d.flows_in:<8}{', '.join(sorted(d.external_peers)) or '-'}")


def cmd_learn(a):
    cfg = load_config(a.config)
    flows = flows_from_pcap(a.pcap)
    data = learn(flows, build_inventory(flows, cfg), a.window)
    Baseline.save(data, a.out)
    m = data["meta"]
    print(f"baseline saved -> {a.out}  (trained on {m['training_hours']} h, confidence: {m['confidence']})")
    for t, p in data["types"].items():
        v = p["volume"]
        print(f"\n[{t}] devices={', '.join(p['devices'])}  internet_facing={p['internet_facing']}")
        for d in p["destinations"]:
            if "interval_median_s" not in d:
                rhythm = "too few flows to judge rhythm"
            elif d["interval_cv"] <= 0.3:
                rhythm = f"periodic: every {d['interval_median_s']}s (cv {d['interval_cv']})"
            else:
                rhythm = f"irregular / event-driven (cv {d['interval_cv']})"
            print(f"   {d['direction']:<3} {d['peer']}:{d['port']}/{d['proto']:<4} {d['scope']:<9} {d['flows']:>5} flows  {rhythm}")
        print(f"   volume/5min  bytes_out mean={v['bytes_out']['mean']} p99={v['bytes_out']['p99']} "
              f"| flows mean={v['flows']['mean']} max={v['flows']['max']}")


def cmd_check(a):
    cfg = load_config(a.config)
    flows = flows_from_pcap(a.pcap)
    devs = find_deviations(flows, build_inventory(flows, cfg), Baseline.load(a.baseline))
    if not devs:
        print("no deviations from baseline")
        return
    print(f"{'FIRST SEEN':<12}{'DEVICE':<20}{'KIND':<20}{'DETAIL':<38}{'COUNT':<7}{'UNANSWERED'}")
    for d in devs:
        print(f"{d.first_iso():<12}{d.device:<20}{d.kind:<20}{d.describe():<38}{d.count:<7}{d.unanswered}")
    sys.exit(1)


# ------------------------------------------------------------------ Phase 2
def print_report(result) -> None:
    print(f"\n=== FINDINGS ({len(result.findings)}) ===")
    if not result.findings:
        print("none - all traffic matches the baselines")
    for f in result.findings:
        print(f"[{f.severity.upper():<8}] {f.kind:<22} {f.device:<20} {f.destination()}")
        print(f"           {f.summary}")
        print("           ATT&CK: " + "; ".join(f"{t['id']} {t['name']}" for t in techniques_for(f)))
        print(f"           first seen {fmt_time(f.first_seen)} UTC, detected {fmt_time(f.detected_at)} UTC")
    print("\n=== DEVICE RISK (0-100) ===")
    print(f"{'DEVICE':<20}{'TYPE':<14}{'SCORE':<7}{'BAND':<10}SIGNALS (new-dest / beacon / volume / unauthorized)")
    for r in result.risks:
        s = r.signals
        print(f"{r.device:<20}{r.type:<14}{r.score:<7}{r.band:<10}"
              f"{s['new_destination']:.2f} / {s['beaconing']:.2f} / {s['volume']:.2f} / {s['unauthorized']:.2f}")

def print_vulns(vulns) -> None:
    print(f"\n=== VULNERABILITY RULES ({len(vulns)}) ===")
    if not vulns:
        print("none - no risky pattern from config/vuln_rules.yaml was seen")
    for v in vulns:
        e = v.evidence
        print(f"[{v.severity.upper():<8}] {v.rule_id} {v.title}  ({v.device}, {e['matching_flows']} connections, {e['distinct_peers']} hosts)")
        print(f"           fix: {v.recommendation}")
        print("           ATT&CK: " + ", ".join(v.attack) + "   controls: " + ", ".join(c["framework"].split()[0] + " " + c["id"] for c in controls_for_ids(v.nist + v.iso)))


def cmd_vuln(a):
    path = Path(a.file)
    settings = load_settings(a.settings)
    if path.name.startswith("conn.log") or path.suffix == ".labeled":
        from .zeek import read_conn_log
        flows = read_conn_log(path, a.max_flows)
        ip = iot23.find_device_ip(flows)
        if ip is None:
            sys.exit("no private device found in this log")
        cfg = iot23.build_config(flows, ip, "device-" + ip, "iot_device")
    else:
        flows = flows_from_pcap(str(path))
        cfg = load_config(a.config)
    vulns = analyse_vulns(flows, build_inventory(flows, cfg))
    print_vulns(vulns)
    if any(v.severity in ("high", "critical") for v in vulns):
        sys.exit(1)


def cmd_iot23(a):
    settings = load_settings(a.settings)
    root = Path(a.root)
    if not root.exists():
        sys.exit(f"{root} does not exist. Put the files at {root}/<capture name>/conn.log.labeled "
                 f"(or try the built-in test files: python tools/make_zeek_sample.py data/iot23_sample)")
    out = Path(a.out)
    results = iot23.evaluate_dataset(root, settings, out, only=set(a.capture) if a.capture else None,
                                     max_flows=a.max_flows or None, train_fraction=a.train_fraction, profile=a.profile)
    if not results:
        sys.exit(f"no conn.log.labeled files found under {root}")
    if any(r["capture"].startswith("SAMPLE-") for r in results):
        print("NOTE: SAMPLE-* captures are SYNTHETIC test files. Their numbers only prove the code runs; do not report them as results.\n")
    print(iot23.format_report(results))
    print(f"\nper-capture dashboards -> {out / 'dashboards'}\nfull results -> {out / 'iot23_results.json'}")


def _alert_manager(a, settings):
    if a.no_alerts:
        return None
    return AlertManager(settings, state_path=a.alert_state)


def cmd_detect(a):
    cfg, settings = load_config(a.config), load_settings(a.settings)
    baseline = Baseline.load(a.baseline)
    manager = _alert_manager(a, settings)
    print("=== ALERTS ===")
    result, alerts, auto_q = analyze_capture(a.pcap, baseline, cfg, settings, manager, a.dashboard)
    if not alerts:
        print("(no alerts)")
    if manager and manager.errors:
        for ch, err in manager.errors:
            print(f"WARNING: alert channel '{ch}' failed: {err}")
    print_report(result)
    print_vulns(getattr(result, "vulns", []))
    for name in auto_q:
        print(f"\nAUTO-QUARANTINE: wrote isolation scripts for {name} (see {settings['response']['script_dir']})")
    if a.dashboard:
        print(f"\ndashboard written -> {a.dashboard}")
    if any(SEV_RANK[f.severity] >= SEV_RANK["high"] for f in result.findings):
        sys.exit(1)


def cmd_watch(a):
    cfg, settings = load_config(a.config), load_settings(a.settings)
    baseline = Baseline.load(a.baseline)
    manager = _alert_manager(a, settings)
    Path(a.dir).mkdir(parents=True, exist_ok=True)

    def on_result(pcap, result, alerts, quarantined):
        worst = max((r.score for r in result.risks), default=0)
        print(f"processed {Path(pcap).name}: {len(result.findings)} findings, {len(alerts)} new alerts, "
              f"highest risk {worst}" + (f", auto-quarantined {quarantined}" if quarantined else ""), flush=True)

    print(f"watching {a.dir} every {a.interval}s (Ctrl+C to stop); dashboard -> {a.dashboard}")
    try:
        n = watch_directory(a.dir, baseline, cfg, settings, manager, a.dashboard, a.interval, a.once, on_result=on_result)
        if a.once:
            print(f"done: {n} capture(s) processed")
    except KeyboardInterrupt:
        print("\nstopped")


def cmd_evaluate(a):
    res = evaluate(a.workdir, load_settings(a.settings), a.config, a.train_hours, a.test_hours, a.attack_at, a.clean_runs)
    print(format_report(res))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"\nfull results -> {a.out}")


def cmd_fleet(a):
    res = fleet.run_fleet(a.workdir, a.config, load_settings(a.settings))
    print("\n" + fleet.format_report(res))
    if a.evaluate:
        print("\nRunning the accuracy evaluation on the fleet (this takes several minutes)...")
        ev = evaluate(Path(a.workdir) / "eval", load_settings(a.settings), a.config or fleet.FLEET_CONFIG, scenarios=ALL_ATTACKS, attack_at=2.0)
        print(format_report(ev))
        (Path(a.workdir) / "evaluation.json").write_text(json.dumps(ev, indent=2), encoding="utf-8")


def cmd_evasion(a):
    res = evasion.run_evasion(a.workdir, a.seeds, settings=load_settings(a.settings), config_path=a.config)
    print("\n" + evasion.format_report(res))
    evasion.save(res, a.out)
    print(f"full results -> {a.out}")
    if a.chart:
        print(f"chart -> {a.chart}" if evasion.make_chart(res, a.chart) else "chart skipped (pip install matplotlib to enable)")


def _resolve_device(a, cfg):
    if a.ip:
        return a.device, a.ip, a.mac or ""
    asset = next((x for x in cfg.assets if x.name == a.device), None)
    if asset and asset.ip:
        return asset.name, asset.ip, asset.mac
    if a.device.startswith("unknown-"):
        return a.device, a.device.split("-", 1)[1], a.mac or ""
    sys.exit(f"cannot find an IP for '{a.device}': pass --ip")


def cmd_isolate(a):
    cfg, settings = load_config(a.config), load_settings(a.settings)
    rc = settings["response"]
    name, ip, mac = _resolve_device(a, cfg)
    entry = quarantine(name, ip, mac, a.reason, a.method or rc["method"], rc["state_file"], rc["script_dir"])
    print(f"{name} ({ip}) marked QUARANTINED. Nothing on your network was changed.")
    print(f"Review and run this on your gateway/firewall:\n  {entry['quarantine_script']}\n")
    print(Path(entry["quarantine_script"]).read_text(encoding="utf-8"))
    print(f"To undo: run {entry['release_script']} on the gateway, then:  python -m iotmon release {name}")


def cmd_release(a):
    rc = load_settings(a.settings)["response"]
    entry = release(a.device, rc["state_file"])
    if entry is None:
        sys.exit(f"{a.device} is not quarantined")
    print(f"{a.device} released. Run {entry['release_script']} on the gateway to remove the block.")


def cmd_quarantined(a):
    state = load_state(load_settings(a.settings)["response"]["state_file"])
    if not state:
        print("no devices quarantined")
    for n, q in state.items():
        print(f"{n:<20}{q['ip']:<14}{q['method']:<10}{q['reason']}")


def cmd_serve(a):
    handler = functools.partial(SimpleHTTPRequestHandler, directory=a.dir)
    server = ThreadingHTTPServer(("127.0.0.1", a.port), handler)     # localhost only
    print(f"dashboard: http://localhost:{a.port}/{a.page}   (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()


def cmd_console(a):
    from . import console
    console.serve(a.root, a.out, a.port, open_browser=not a.no_browser)


def main(argv=None):
    p = argparse.ArgumentParser(prog="iotmon", description="IoT device security monitoring")
    p.add_argument("--config", default=None, help="path to devices.yaml")
    p.add_argument("--settings", default=None, help="path to settings.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate", help="generate a synthetic smart-office pcap")
    s.add_argument("--out", required=True)
    s.add_argument("--hours", type=float, default=24)
    s.add_argument("--start-hour", type=float, default=0, help="hours after day-0 00:00 UTC")
    s.add_argument("--attack-at", type=float, default=None, help="hours into the capture when the attacks begin")
    s.add_argument("--attacks", default=None, help=f"comma list from: {', '.join(ALL_ATTACKS)} (default: beacon; the last four need --config config/devices_fleet.yaml)")
    s.add_argument("--seed", type=int, default=42)
    s.set_defaults(fn=cmd_simulate)

    s = sub.add_parser("capture", help="live capture from an interface (needs root/Npcap)")
    s.add_argument("--iface", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--duration", type=int, default=60)
    s.set_defaults(fn=cmd_capture)

    s = sub.add_parser("flows", help="show / export flows from a pcap")
    s.add_argument("pcap")
    s.add_argument("--csv")
    s.add_argument("--head", type=int, default=15)
    s.set_defaults(fn=cmd_flows)

    s = sub.add_parser("inventory", help="device inventory from a pcap")
    s.add_argument("pcap")
    s.set_defaults(fn=cmd_inventory)

    s = sub.add_parser("learn", help="learn per-device-type baselines")
    s.add_argument("pcap")
    s.add_argument("--out", default="data/baseline.json")
    s.add_argument("--window", type=int, default=300)
    s.set_defaults(fn=cmd_learn)

    s = sub.add_parser("check", help="(Phase 1) quick baseline comparison")
    s.add_argument("pcap")
    s.add_argument("--baseline", default="data/baseline.json")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("detect", help="full analysis: findings, risk scores, alerts, dashboard")
    s.add_argument("pcap")
    s.add_argument("--baseline", default="data/baseline.json")
    s.add_argument("--dashboard", default=None, help="write the HTML dashboard here")
    s.add_argument("--no-alerts", action="store_true", help="analyse only, send no alerts")
    s.add_argument("--alert-state", default=None, help="file remembering sent alerts (for de-duplication across runs)")
    s.set_defaults(fn=cmd_detect)

    s = sub.add_parser("watch", help="analyse every new .pcap that appears in a folder")
    s.add_argument("--dir", default="data/incoming")
    s.add_argument("--baseline", default="data/baseline.json")
    s.add_argument("--dashboard", default="data/dashboard.html")
    s.add_argument("--interval", type=float, default=10)
    s.add_argument("--once", action="store_true", help="process what is there now and exit")
    s.add_argument("--no-alerts", action="store_true")
    s.add_argument("--alert-state", default="data/alert_state.json")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("fleet", help="run everything on the 20-device fleet (config/devices_fleet.yaml): 9 attacks, timings, dashboard")
    s.add_argument("--workdir", default="data/fleet")
    s.add_argument("--evaluate", action="store_true", help="also run the full accuracy evaluation on the fleet (slower)")
    s.set_defaults(fn=cmd_fleet)

    s = sub.add_parser("evasion", help="test the detector against an attacker who tries to hide (before/after the rhythm detector)")
    s.add_argument("--workdir", default="data/evasion")
    s.add_argument("--seeds", type=int, default=2, help="runs per attack setting (more = steadier numbers, slower)")
    s.add_argument("--out", default="data/evasion.json")
    s.add_argument("--chart", default="data/evasion.png", help="PNG chart (needs matplotlib; skipped if missing)")
    s.set_defaults(fn=cmd_evasion)

    s = sub.add_parser("evaluate", help="measure detection quality against ground truth")
    s.add_argument("--workdir", default="data/eval")
    s.add_argument("--out", default="data/evaluation.json")
    s.add_argument("--train-hours", type=float, default=24)
    s.add_argument("--test-hours", type=float, default=6)
    s.add_argument("--attack-at", type=float, default=2.0)
    s.add_argument("--clean-runs", type=int, default=3)
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("iot23", help="run on the real labelled IoT-23 dataset and score the detectors against its labels")
    s.add_argument("root", nargs="?", default="data/iot23", help="folder holding <capture name>/conn.log.labeled")
    s.add_argument("--capture", action="append", help="only this capture (repeat for several)")
    s.add_argument("--max-flows", type=int, default=300000, help="read at most this many flows per capture (0 = all; big files need lots of memory)")
    s.add_argument("--train-fraction", type=float, default=0.5, help="share of each capture (by time) used to learn the baseline")
    s.add_argument("--out", default="data/iot23_out")
    s.add_argument("--profile", choices=["tuned", "original"], default="tuned",
                   help="'original' = exact-IP matching, no extra filters (the first version); 'tuned' = generalised matching + filters")
    s.set_defaults(fn=cmd_iot23)

    s = sub.add_parser("vuln", help="rule-based vulnerability analysis of a pcap or a Zeek conn.log(.labeled)")
    s.add_argument("file")
    s.add_argument("--max-flows", type=int, default=300000)
    s.set_defaults(fn=cmd_vuln)

    s = sub.add_parser("isolate", help="write a quarantine script for a device (never changes the network itself)")
    s.add_argument("device")
    s.add_argument("--ip", default=None)
    s.add_argument("--mac", default=None)
    s.add_argument("--method", choices=["iptables", "nftables", "windows"], default=None)
    s.add_argument("--reason", default="suspected compromise")
    s.set_defaults(fn=cmd_isolate)

    s = sub.add_parser("release", help="mark a quarantined device as released")
    s.add_argument("device")
    s.set_defaults(fn=cmd_release)

    s = sub.add_parser("quarantined", help="list quarantined devices")
    s.set_defaults(fn=cmd_quarantined)

    s = sub.add_parser("console", help="open the browser control page: run the IoT-23 evaluation and compare profiles with buttons")
    s.add_argument("--root", default="data/iot23", help="folder holding <capture name>/conn.log.labeled")
    s.add_argument("--out", default="data/console_out")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--no-browser", action="store_true")
    s.set_defaults(fn=cmd_console)

    s = sub.add_parser("serve", help="serve the dashboard on http://localhost:PORT")
    s.add_argument("--dir", default="data")
    s.add_argument("--page", default="dashboard.html")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
