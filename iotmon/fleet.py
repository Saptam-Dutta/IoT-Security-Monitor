"""Fleet run: the same pipeline on a 20-device smart office, with timings and a ground-truth check.

    python -m iotmon fleet               # train, attack day with 9 attacks, dashboard, timings (about 3 minutes)
    python -m iotmon fleet --evaluate    # also the full accuracy evaluation on the fleet (several more minutes)

What it shows:
  * the system keeps working when the network grows (20 devices, 11 device types, 9 attack scenarios);
  * how long each stage takes and how many packets per second it analyses (scalability evidence);
  * every attack is found, and a worm-style internet scan becomes ONE finding instead of dozens.
Everything is written to data/fleet/ so your 9-device lab results are never touched.
"""
import copy
import json
import time
from pathlib import Path

from .alerts import AlertManager
from .baseline import Baseline, learn
from .config import DEFAULT_CONFIG, load_config
from .detect import SEV_RANK
from .evaluate import _matches, _related
from .flows import flows_from_pcap
from .inventory import build_inventory
from .monitor import analyze_capture
from .settings import load_settings
from .simulator import ALL_ATTACKS, simulate

FLEET_CONFIG = DEFAULT_CONFIG.parent / "devices_fleet.yaml"


def run_fleet(workdir="data/fleet", config_path=None, settings=None, train_hours=24, test_hours=6, seed=900,
              progress=print) -> dict:
    config_path = config_path or FLEET_CONFIG
    cfg = load_config(config_path)
    settings = copy.deepcopy(settings or load_settings())
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    # keep this run's alerts / quarantine state away from the 9-device lab's files
    settings["response"].update(state_file=str(work / "quarantine.json"), script_dir=str(work / "quarantine"))
    settings["alerts"]["channels"]["file"]["path"] = str(work / "alerts.jsonl")
    settings["alerts"]["channels"]["console"]["enabled"] = False
    for p in (work / "quarantine.json", work / "alerts.jsonl", work / "alert_state.json"):
        p.unlink(missing_ok=True)

    t = {}

    def stage(name):
        t[name] = time.perf_counter()

    def done(name):
        t[name] = round(time.perf_counter() - t[name], 1)
        return t[name]

    iot = [a for a in cfg.assets if a.role == "iot"]
    progress(f"Fleet: {len(cfg.assets)} registered devices ({len(iot)} monitored IoT, {len({a.type for a in iot})} types)")
    train = work / "train.pcap"
    stage("simulate_train")
    tinfo = simulate(train, train_hours, seed=seed, config_path=config_path)
    progress(f"  simulated {train_hours:.0f} h training day: {tinfo['packets']:,} packets ({done('simulate_train')} s)")
    stage("parse_train")
    tflows = flows_from_pcap(str(train))
    progress(f"  parsed into {len(tflows):,} flows ({done('parse_train')} s)")
    stage("learn")
    base = Baseline(learn(tflows, build_inventory(tflows, cfg), settings["detection"]["window_seconds"]))
    Baseline.save(base.data, work / "baseline.json")
    progress(f"  learned baselines for {len(base.types)} device types ({done('learn')} s)")

    attack = work / "attack.pcap"
    ainfo = simulate(attack, test_hours, train_hours, 1.0, seed + 7, config_path, list(ALL_ATTACKS))
    labels = json.loads(attack.with_suffix(".labels.json").read_text(encoding="utf-8"))
    progress(f"  simulated {test_hours:.0f} h attack day with {len(labels)} attacks: {ainfo['packets']:,} packets")
    stage("analyze")
    manager = AlertManager(settings, state_path=str(work / "alert_state.json"))
    result, alerts, quarantined = analyze_capture(attack, base, cfg, settings, manager, work / "dashboard.html")
    secs = done("analyze")
    progress(f"  analysed (parse + detect + score + alert + dashboard) in {secs} s = {ainfo['packets'] / secs:,.0f} packets/s")

    min_rank = SEV_RANK[settings["alerts"]["min_severity"]]
    alertable = [f for f in result.findings if SEV_RANK[f.severity] >= min_rank]
    rows = []
    for lab in labels:
        hits = [f for f in alertable if _matches(f, lab)]
        rows.append({"attack": lab["attack"], "device": lab["device"], "detected": bool(hits),
                     "time_to_detect_s": round(min(f.detected_at for f in hits) - lab["start"]) if hits else None,
                     "found_by": sorted({f.kind for f in hits})})
    stray = [f for f in alertable if not any(_matches(f, l) or _related(f, l) for l in labels)]
    out = {
        "fleet": {"registered_devices": len(cfg.assets), "monitored_iot": len(iot), "device_types": len({a.type for a in iot})},
        "timing_s": {k: v for k, v in t.items()},
        "traffic": {"train_packets": tinfo["packets"], "train_flows": len(tflows), "attack_packets": ainfo["packets"],
                    "analysis_packets_per_s": round(ainfo["packets"] / secs)},
        "attacks": rows,
        "summary": {"attacks": len(rows), "detected": sum(r["detected"] for r in rows),
                    "findings": len(result.findings), "alertable_findings": len(alertable), "alerts_sent": len(alerts),
                    "unexplained_alertable_findings": [f.summary for f in stray],
                    "auto_quarantined": quarantined,
                    "top_risks": [(r.device, r.score, r.band) for r in result.risks[:6] if r.score]},
        "dashboard": str(work / "dashboard.html"),
    }
    (work / "fleet_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def format_report(res: dict) -> str:
    f, tm, tr, s = res["fleet"], res["timing_s"], res["traffic"], res["summary"]
    lines = [f"FLEET: {f['registered_devices']} devices ({f['monitored_iot']} monitored IoT, {f['device_types']} types)", "",
             f"{'ATTACK':<30}{'DEVICE':<20}{'DETECTED':<10}{'TIME TO DETECT':<16}FOUND BY"]
    for r in res["attacks"]:
        t = "-" if r["time_to_detect_s"] is None else f"{r['time_to_detect_s'] // 60} min {r['time_to_detect_s'] % 60} s"
        lines.append(f"{r['attack']:<30}{r['device']:<20}{'YES' if r['detected'] else 'NO':<10}{t:<16}{', '.join(r['found_by']) or '-'}")
    lines += ["", f"Attacks detected     : {s['detected']} of {s['attacks']}",
              f"Findings / alerts    : {s['findings']} findings, {s['alertable_findings']} alertable, {s['alerts_sent']} alerts sent",
              f"Unexplained alerts   : {len(s['unexplained_alertable_findings'])}",
              f"Auto-quarantined     : {', '.join(s['auto_quarantined']) or 'none'}",
              "Highest risk         : " + ", ".join(f"{d} {sc}" for d, sc, _ in s["top_risks"]),
              "", "SPEED",
              f"  train capture      : {tr['train_packets']:,} packets, {tr['train_flows']:,} flows "
              f"(simulate {tm['simulate_train']} s, parse {tm['parse_train']} s, learn {tm['learn']} s)",
              f"  attack-day analysis: {tr['attack_packets']:,} packets in {tm['analyze']} s = {tr['analysis_packets_per_s']:,} packets/s",
              f"  dashboard          : {res['dashboard']}"]
    for fp in s["unexplained_alertable_findings"]:
        lines.append(f"  unexplained: {fp}")
    return "\n".join(lines)
