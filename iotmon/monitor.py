"""Putting it all together: capture file -> detection -> alerts -> response -> dashboard.

analyze_capture() is the whole pipeline for one pcap.
watch_directory() repeats it for every new .pcap that appears in a folder,
which is how a real deployment runs: a capture box rotates a pcap every few
minutes and this loop picks each one up, keeping ONE dashboard up to date.
"""
import time
from pathlib import Path

from .alerts import AlertManager
from .baseline import Baseline
from .config import Config
from .dashboard import write_dashboard
from .detect import DetectionResult, run_detection
from .flows import flows_from_pcap
from .inventory import build_inventory
from .isolate import apply_policy, load_state
from .vuln import analyse as analyse_vulns


def analyze_capture(pcap, baseline: Baseline, cfg: Config, settings: dict, manager: AlertManager | None = None,
                    dashboard=None, refresh: int | None = None, history: list | None = None):
    """Run the full pipeline on one capture. Returns (result, new_alerts, auto_quarantined)."""
    flows = flows_from_pcap(str(pcap))
    inventory = build_inventory(flows, cfg)
    result: DetectionResult = run_detection(flows, inventory, baseline, settings)
    result.vulns = analyse_vulns(flows, inventory)          # rule-based exposure analysis (config/vuln_rules.yaml)
    alerts = manager.process(result.findings) if manager else []
    quarantined_now = apply_policy(result.risks, settings)
    if history is not None:
        history.extend(alerts)
    if dashboard:
        write_dashboard(dashboard, result, history if history is not None else alerts,
                        load_state(settings["response"]["state_file"]), baseline, settings, refresh, vulns=result.vulns)
    return result, alerts, quarantined_now


def watch_directory(directory, baseline: Baseline, cfg: Config, settings: dict, manager: AlertManager | None,
                    dashboard=None, interval: float = 10, once: bool = False, refresh: int = 30,
                    max_loops: int | None = None, on_result=None) -> int:
    """Process every new *.pcap in `directory`. Returns the number of captures processed."""
    seen: set[Path] = set()
    history: list = []
    processed, loops = 0, 0
    while True:
        for p in sorted(Path(directory).glob("*.pcap")):
            if p in seen:
                continue
            if not once and time.time() - p.stat().st_mtime < 2:
                continue                                  # probably still being written
            seen.add(p)
            result, alerts, quarantined = analyze_capture(p, baseline, cfg, settings, manager, dashboard, refresh, history)
            processed += 1
            if on_result:
                on_result(p, result, alerts, quarantined)
        loops += 1
        if once or (max_loops is not None and loops >= max_loops):
            return processed
        time.sleep(interval)
