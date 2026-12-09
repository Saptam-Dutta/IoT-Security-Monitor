"""Measure how good the detector actually is (this is the number your report needs).

Method (standard for a detection system):
  1. Train a baseline on a clean day.
  2. Run N *attack* captures, one scenario each, with a ground-truth label file.
  3. Run M *clean* captures that contain no attack at all.
  4. Score:
       detected?        did at least one alertable finding hit the labelled device (and server)?
       time to detect   earliest moment a live system could have raised it, minus attack start
       false positives  alertable findings that match no attack (all findings in clean runs)

  recall    = attacks detected / attacks run
  precision = true-positive findings / (true-positive + false-positive findings)
  false alarms per day = false positives in clean traffic, scaled to 24 h

"Alertable" means severity >= the alert threshold in settings.yaml.
"""
import json
from pathlib import Path

from .baseline import Baseline, learn
from .config import load_config
from .detect import SEV_RANK, run_detection
from .flows import flows_from_pcap
from .inventory import build_inventory
from .settings import load_settings
from .simulator import ALL_ATTACKS, ATTACKS, simulate


def _matches(finding, label: dict) -> bool:
    if finding.device != label["device"]:
        return False
    peers = label.get("peers") or []
    if not peers:
        return True
    seen = {p.strip() for p in finding.peer.split(",") if p.strip()} | set(finding.evidence.get("peers", []))
    return any(p in seen for p in peers)


def _related(finding, label: dict) -> bool:
    """A finding on the attacked device after the attack began is a side effect of that attack, not a false alarm
    (for example the extra connections an infected plug makes to its normal cloud)."""
    return finding.device == label["device"] and finding.last_seen >= label["start"]


def evaluate(workdir, settings: dict | None = None, config_path=None, train_hours: float = 24,
             test_hours: float = 6, attack_at: float = 2.0, clean_runs: int = 3, seed: int = 100,
             scenarios=None) -> dict:
    cfg = load_config(config_path)
    settings = settings or load_settings()
    min_rank = SEV_RANK[settings["alerts"]["min_severity"]]
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)

    train = work / "eval_train.pcap"
    simulate(train, train_hours, seed=seed, config_path=config_path)
    tflows = flows_from_pcap(str(train))
    baseline = Baseline(learn(tflows, build_inventory(tflows, cfg), settings["detection"]["window_seconds"]))

    def analyse(pcap):
        flows = flows_from_pcap(str(pcap))
        return run_detection(flows, build_inventory(flows, cfg), baseline, settings)

    rows, tp_total, fp_attack = [], 0, 0
    for i, name in enumerate(scenarios or ATTACKS):
        pcap = work / f"eval_{name}.pcap"
        simulate(pcap, test_hours, train_hours, attack_at, seed + 1 + i, config_path, attacks=[name])
        label = json.loads(pcap.with_suffix(".labels.json").read_text(encoding="utf-8"))[0]
        alertable = [f for f in analyse(pcap).findings if SEV_RANK[f.severity] >= min_rank]
        hits = [f for f in alertable if _matches(f, label)]
        misses = [f for f in alertable if not _matches(f, label) and not _related(f, label)]
        tp_total += len(hits)
        fp_attack += len(misses)
        rows.append({
            "scenario": name, "device": label["device"], "detected": bool(hits),
            "time_to_detect_s": round(min(f.detected_at for f in hits) - label["start"]) if hits else None,
            "found_by": sorted({f.kind for f in hits}), "false_positives": [f.summary for f in misses],
        })

    clean_rows, fp_clean = [], 0
    for j in range(clean_runs):
        pcap = work / f"eval_clean_{j}.pcap"
        simulate(pcap, test_hours, train_hours, None, seed + 50 + j, config_path)
        bad = [f for f in analyse(pcap).findings if SEV_RANK[f.severity] >= min_rank]
        fp_clean += len(bad)
        clean_rows.append({"run": j, "false_positives": [f.summary for f in bad]})

    detected = sum(r["detected"] for r in rows)
    fp = fp_attack + fp_clean
    ttd = [r["time_to_detect_s"] for r in rows if r["time_to_detect_s"] is not None]
    clean_hours = clean_runs * test_hours
    return {
        "config": {"train_hours": train_hours, "test_hours": test_hours, "clean_runs": clean_runs,
                   "min_severity": settings["alerts"]["min_severity"]},
        "scenarios": rows, "clean": clean_rows,
        "summary": {
            "attacks": len(rows), "detected": detected,
            "recall": round(detected / len(rows), 3) if rows else None,
            "precision": round(tp_total / (tp_total + fp), 3) if (tp_total + fp) else 1.0,
            "false_positives": fp, "clean_hours": clean_hours,
            "false_alarms_per_day": round(fp_clean / clean_hours * 24, 2) if clean_hours else None,
            "median_time_to_detect_s": sorted(ttd)[len(ttd) // 2] if ttd else None,
        },
    }


def format_report(res: dict) -> str:
    s, c = res["summary"], res["config"]
    lines = [f"Evaluation: trained on {c['train_hours']:.0f} h of clean traffic, tested on {c['test_hours']:.0f} h captures, "
             f"alert threshold = {c['min_severity']}", "",
             f"{'SCENARIO':<15}{'DEVICE':<20}{'DETECTED':<10}{'TIME TO DETECT':<16}FOUND BY"]
    for r in res["scenarios"]:
        t = "-" if r["time_to_detect_s"] is None else f"{r['time_to_detect_s'] // 60} min {r['time_to_detect_s'] % 60} s"
        lines.append(f"{r['scenario']:<15}{r['device']:<20}{'YES' if r['detected'] else 'NO':<10}{t:<16}{', '.join(r['found_by']) or '-'}")
    lines += ["", f"Attacks detected     : {s['detected']} of {s['attacks']}  (recall {s['recall']:.0%})" if s["recall"] is not None else "",
              f"Precision            : {s['precision']:.0%}",
              f"False alarms         : {s['false_positives']} total; {s['false_alarms_per_day']} per day of clean traffic "
              f"({s['clean_hours']:.0f} clean hours tested)",
              f"Median time to detect: {s['median_time_to_detect_s']} s" if s["median_time_to_detect_s"] is not None else ""]
    for r in res["scenarios"]:
        for fp in r["false_positives"]:
            lines.append(f"  false positive in {r['scenario']} run: {fp}")
    for r in res["clean"]:
        for fp in r["false_positives"]:
            lines.append(f"  false positive in clean run {r['run']}: {fp}")
    return "\n".join(l for l in lines if l is not None)
