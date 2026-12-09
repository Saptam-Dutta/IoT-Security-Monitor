"""Adversarial testing: how well does the detector hold up against an attacker who TRIES to hide?

The normal evaluation (evaluate.py) uses attacks that make no effort to evade. A real attacker will:
  * randomize the timing of the call-backs (jitter)          -> experiment "timing"
  * call back slowly                                          -> experiment "rate_new"
  * hide behind a server the device already talks to          -> experiment "known_dest"
  * steal data in small pieces inside the device's normal noise -> experiment "low_volume" (a known blind spot)

Each experiment is a SWEEP: the attack gets steadily stealthier and we record whether it is still caught,
how long it takes, and which detector caught it. Every capture is analysed twice, with the rhythm detector
OFF and ON, which is the before/after of the fix this module motivated.

Run:  python -m iotmon evasion [--seeds 2] [--chart data/evasion.png]
"""
import copy
import json
import textwrap
from pathlib import Path

from .baseline import Baseline, learn
from .config import load_config
from .detect import SEV_RANK, run_detection
from .evaluate import _matches
from .flows import flows_from_pcap
from .inventory import build_inventory
from .settings import load_settings
from .simulator import CAMERA_CLOUD, C2_SERVER, EPOCH0, Simulator, simulate


class EvasionSimulator(Simulator):
    """Normal office traffic plus ONE configurable, deliberately stealthy call-back channel."""

    def callback_channel(self, host, start, end, server, port, interval, jitter, payload=(120, 180)):
        dst = self.external(server)
        t = start
        while t < end:
            self.tcp_session(t, host, dst, port, self.rng.randint(*payload), self.rng.randint(40, 100))
            t += max(5.0, interval * (1 + self.rng.uniform(-jitter, jitter)))
        return {"peers": [server], "interval_s": interval, "jitter_fraction": jitter, "start": start}

    def run_evasion(self, hours, start_hour, attack_at, device, **params):
        self.run(hours, start_hour, None)
        start = EPOCH0 + (start_hour + attack_at) * 3600
        info = self.callback_channel(self.hosts[device], start, EPOCH0 + (start_hour + hours) * 3600, **params)
        self.pkts.sort(key=lambda p: p[0])
        return [{"device": device, "attack": "evasive_callback", **info}]


def _label(sec: float) -> str:
    return f"{sec / 3600:g} h" if sec >= 3600 else f"{sec / 60:g} min" if sec >= 120 else f"{sec:g} s"


def experiments() -> dict:
    thermo = dict(device="thermostat-07", server=C2_SERVER, port=4444)
    cam = dict(device="ipcam-03", server=CAMERA_CLOUD, port=443, payload=(1800, 2200))
    return {
        "timing": {
            "title": "A. Random timing (jitter) on a call-back every 5 min to a NEW server",
            "points": [(f"jitter ±{int(j * 100)}%", dict(thermo, interval=300, jitter=j)) for j in (0, .1, .25, .5, .75, 1.0)]},
        "rate_new": {
            "title": "B. Slower call-backs to a NEW server",
            "points": [(f"every {_label(i)}", dict(thermo, interval=i, jitter=0.1)) for i in (30, 120, 300, 900, 1800, 3600)]},
        "known_dest": {
            "title": "C. Call-backs hidden behind a server the camera ALREADY uses (its vendor cloud)",
            "points": [(f"every {_label(i)}", dict(cam, interval=i, jitter=0.1)) for i in (3600, 1800, 900, 300, 120)]},
        "low_volume": {
            "title": "D. Data theft through the camera's vendor cloud at its NORMAL 6-hourly rhythm (size per upload)",
            "points": [(f"{kb} KB", dict(cam, interval=21600, jitter=0.05, payload=(kb * 1000, kb * 1000)))
                       for kb in (5, 20, 40, 100, 500)]},
    }


def run_evasion(workdir, seeds: int = 2, train_hours: float = 24, test_hours: float = 8, attack_at: float = 1.0,
                settings: dict | None = None, config_path=None, progress=print) -> dict:
    cfg = load_config(config_path)
    settings = settings or load_settings()
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    train = work / "evasion_train.pcap"
    simulate(train, train_hours, seed=900, config_path=config_path)
    tflows = flows_from_pcap(str(train))
    baseline = Baseline(learn(tflows, build_inventory(tflows, cfg), settings["detection"]["window_seconds"]))
    min_rank = SEV_RANK[settings["alerts"]["min_severity"]]
    modes = {"off": copy.deepcopy(settings), "on": copy.deepcopy(settings)}
    modes["off"]["detection"]["rhythm"]["enabled"] = False
    modes["on"]["detection"]["rhythm"]["enabled"] = True

    out = {"config": {"seeds": seeds, "train_hours": train_hours, "test_hours": test_hours, "attack_at_h": attack_at},
           "experiments": {}}
    for key, exp in experiments().items():
        rows = []
        for label, params in exp["points"]:
            row = {"label": label, "interval_s": params["interval"], "jitter": params["jitter"],
                   "off": {"hits": 0, "ttd": [], "kinds": set()}, "on": {"hits": 0, "ttd": [], "kinds": set()}}
            for s in range(seeds):
                pcap = work / f"evasion_{key}_{len(rows)}_{s}.pcap"
                sim = EvasionSimulator(cfg, 1000 + 37 * s + len(rows))
                labels = sim.run_evasion(test_hours, train_hours, attack_at, **params)
                sim.write_pcap(pcap)
                flows = flows_from_pcap(str(pcap))
                inv = build_inventory(flows, cfg)
                for mode, st in modes.items():
                    findings = run_detection(flows, inv, baseline, st).findings
                    hits = [f for f in findings if SEV_RANK[f.severity] >= min_rank and _matches(f, labels[0])]
                    if hits:
                        row[mode]["hits"] += 1
                        row[mode]["ttd"].append(round(min(f.detected_at for f in hits) - labels[0]["start"]))
                        row[mode]["kinds"] |= {f.kind for f in hits}
                pcap.unlink()                                  # keep the work folder small
            for mode in ("off", "on"):
                t = sorted(row[mode]["ttd"])
                row[mode] = {"detected": row[mode]["hits"], "of": seeds, "median_ttd_s": t[len(t) // 2] if t else None,
                             "found_by": sorted(row[mode]["kinds"])}
            rows.append(row)
            progress(f"  {exp['title'][:2]} {label:<14} rhythm OFF {row['off']['detected']}/{seeds}   ON {row['on']['detected']}/{seeds}")
        out["experiments"][key] = {"title": exp["title"], "rows": rows}
    return out


def _ttd(sec):
    return "-" if sec is None else f"{sec // 60} min" if sec >= 60 else f"{sec} s"


def format_report(res: dict) -> str:
    n = res["config"]["seeds"]
    lines = [f"Evasion test: {n} run(s) per point, {res['config']['test_hours']:.0f} h captures, attack starts at hour "
             f"{res['config']['attack_at_h']:g}.", "Detected = an alertable finding on the attacked device and server.", ""]
    for exp in res["experiments"].values():
        lines += [exp["title"], f"  {'ATTACK':<16}{'RHYTHM DETECTOR OFF':<34}{'RHYTHM DETECTOR ON'}"]
        for r in exp["rows"]:
            def cell(m):
                c = r[m]
                return f"{c['detected']}/{c['of']}  ttd {_ttd(c['median_ttd_s']):<8} {','.join(k.lower() for k in c['found_by']) or 'MISSED'}"
            lines.append(f"  {r['label']:<16}{cell('off'):<34.34}{cell('on')}")
        lines.append("")
    return "\n".join(lines)


def make_chart(res: dict, path) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    fig, axes = plt.subplots(2, 2, figsize=(11, 7), dpi=150)
    for ax, exp in zip(axes.flat, res["experiments"].values()):
        labels = [r["label"].replace("every ", "") for r in exp["rows"]]
        x = range(len(labels))
        n = res["config"]["seeds"]
        ax.bar([i - 0.2 for i in x], [100 * r["off"]["detected"] / n for r in exp["rows"]], 0.4, label="rhythm detector off", color="#8aa4c8")
        ax.bar([i + 0.2 for i in x], [100 * r["on"]["detected"] / n for r in exp["rows"]], 0.4, label="rhythm detector on", color="#00807A")
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8)
        ax.set_ylim(0, 112)
        ax.set_ylabel("attacks detected (%)")
        ax.set_title(textwrap.fill(exp["title"], 58), fontsize=9)
        ax.spines[["top", "right"]].set_visible(False)
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, fontsize=9, frameon=False)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(path)
    return True


def save(res: dict, path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(res, indent=2), encoding="utf-8")
