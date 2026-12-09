"""Run the monitor on the REAL, labelled IoT-23 dataset (Stratosphere Lab) and measure it against the labels.

IoT-23 provides, per capture, a Zeek `conn.log.labeled` file: every conversation is labelled Benign or Malicious
(with a detailed label such as C&C or PartOfAHorizontalPortScan).  Folder layout expected:

    data/iot23/<capture name>/conn.log.labeled         (or  <capture name>/bro/conn.log.labeled)

Protocol (the same for every capture, so results are comparable)
  1. Read the flows (zeek.py).  Find the monitored device: the private IP that starts the most conversations.
     Every other private IP is registered as infrastructure (the LAN gateway, other hosts).
  2. Split time: the first `train_fraction` (default 50%) trains, the rest tests.
  3. Baseline = what is labelled BENIGN in the training part.  If the device has (almost) no benign traffic there,
     the baseline is "cold start": nothing is known as normal, and only behaviour rules and scan/beacon logic can fire.
  4. Detect on the test part, then score against the labels at FLOW level:
         true positive  = a malicious flow covered by a finding about that device (same server, within the finding's time span)
         false positive = a benign flow covered by a finding
         false negative = a malicious flow no finding covers
  5. Also report: was the device flagged at all, time to first detection, highest risk score, vulnerability rules fired.

Honest limits: one device per capture, no MAC addresses, lab-recorded traffic, destination matching by exact IP.
"""
import ipaddress
import json
from collections import Counter
from pathlib import Path

import numpy as np
import yaml

from .baseline import Baseline, _stats, learn
from .config import AssetEntry, Config
from .detect import SEV_RANK, fmt_time, run_detection
from .inventory import build_inventory
from .net import is_internal
from .vuln import analyse as analyse_vulns
from .zeek import pseudo_mac, read_conn_log

DEFAULT_MAP = Path(__file__).resolve().parent.parent / "config" / "iot23.yaml"
MIN_TRAIN_FLOWS = 30


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in (extra or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def apply_profile(settings: dict, capture_map: dict, profile: str) -> tuple[dict, bool]:
    """'original' = exact-IP matching, settings untouched.  'tuned' = the extra settings in config/iot23.yaml
    plus generalised destination matching (see Baseline).  Returns (settings, generalize)."""
    if profile == "original":
        return settings, False
    return _merge(settings, capture_map.get("tuned_settings") or {}), True


def load_capture_map(path=None) -> dict:
    p = Path(path or DEFAULT_MAP)
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.exists() else {}


def discover(root) -> list[tuple[str, Path]]:
    """[(capture name, path to conn.log.labeled)] under `root`, sorted by name."""
    out = []
    for p in sorted(Path(root).glob("*")):
        if not p.is_dir():
            continue
        for cand in (p / "conn.log.labeled", p / "bro" / "conn.log.labeled", p / "conn.log"):
            if cand.exists():
                out.append((p.name, cand))
                break
    return out


def find_device_ip(flows) -> str | None:
    """The private IP that initiates the most conversations (the IoT device in a one-device capture)."""
    c = Counter(f.src_ip for f in flows if is_internal(f.src_ip) and not f.src_ip.startswith(("224.", "239.", "255.", "127.")))
    return c.most_common(1)[0][0] if c else None


def build_config(flows, device_ip: str, name: str, dtype: str) -> Config:
    """An in-memory asset register: the device is `iot`, every other private host is `infrastructure`."""
    ips = {x for f in flows for x in (f.src_ip, f.dst_ip) if is_internal(x)}
    nets = {"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"}
    subnet = next((ipaddress.ip_network(n) for n in sorted(nets) if ipaddress.ip_address(device_ip) in ipaddress.ip_network(n)),
                  ipaddress.ip_network("192.168.0.0/16"))
    assets = [AssetEntry(mac=pseudo_mac(device_ip), name=name, type=dtype, role="iot", ip=device_ip)]
    for ip in sorted(ips - {device_ip}):
        if ipaddress.ip_address(ip) in subnet:
            assets.append(AssetEntry(mac=pseudo_mac(ip), name=f"lan-host-{ip}", type="lan_host", role="infrastructure", ip=ip))
    return Config(iot_subnet=subnet, gateway=str(next(subnet.hosts())), assets=assets)


def cold_baseline(name: str, dtype: str, window: int) -> dict:
    """A baseline that knows NO destinations: used when a capture has no clean traffic to learn from."""
    z = _stats(np.zeros(1))
    return {"meta": {"learned_at": "", "capture_start": 0, "capture_end": 0, "training_hours": 0, "window_seconds": window,
                     "confidence": "cold start (no benign traffic to learn from)"},
            "types": {dtype: {"devices": [name], "windows_observed": 0, "internet_facing": False, "destinations": [],
                              "volume": {m: dict(z) for m in ("bytes_out", "bytes_in", "flows", "peers")}}}}


# ----------------------------------------------------------------------------- scoring against labels
def _peers(f) -> set[str]:
    return {p.strip() for p in f.peer.split(",") if p.strip() and p.strip() != "..."} | set(f.evidence.get("peers", []))


def covers(finding, flow, device_ip: str, peers: set | None = None) -> bool:
    """Does this finding account for this flow?"""
    if device_ip not in (flow.src_ip, flow.dst_ip):
        return False
    if not (finding.first_seen - 1 <= flow.start <= finding.last_seen + 1):
        return False
    other = flow.dst_ip if flow.src_ip == device_ip else flow.src_ip
    if finding.kind == "OUTBOUND_SCAN":
        return flow.src_ip == device_ip and not is_internal(flow.dst_ip) and flow.dst_port in finding.evidence.get("ports", [flow.dst_port])
    peers = _peers(finding) if peers is None else peers
    return not peers or other in peers


def score_flows(findings, test_flows, device_ip: str) -> dict:
    mine = [f for f in findings if f.device_ip == device_ip]
    pc = {id(f): _peers(f) for f in mine}
    tp = fp = fn = tn = 0
    first_mal = None
    first_hit = None
    for fl in test_flows:
        if device_ip not in (fl.src_ip, fl.dst_ip):
            continue
        mal = fl.label == "Malicious"
        hit = next((f for f in mine if covers(f, fl, device_ip, pc[id(f)])), None)
        if mal:
            first_mal = fl.start if first_mal is None else min(first_mal, fl.start)
            if hit:
                tp += 1
                first_hit = hit.detected_at if first_hit is None else min(first_hit, hit.detected_at)
            else:
                fn += 1
        else:
            fp += int(bool(hit))
            tn += int(not hit)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    ttd = max(0.0, first_hit - first_mal) if first_hit is not None and first_mal is not None else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1, "time_to_detect_s": ttd}


# ----------------------------------------------------------------------------- one capture
def run_capture(name: str, path, settings: dict, capture_map: dict | None = None, max_flows: int | None = 300000,
                train_fraction: float = 0.5, vuln_rules=None, profile: str = "tuned") -> dict:
    """Process one capture. Returns a result dict plus the objects needed to draw a dashboard (key '_objects')."""
    flows = read_conn_log(path, max_flows)
    if not flows:
        return {"capture": name, "error": "no IPv4 flows could be read from this file"}
    capture_map = capture_map if capture_map is not None else load_capture_map()
    settings, generalize = apply_profile(settings, capture_map, profile)
    entry = (capture_map.get("captures") or {}).get(name) or capture_map.get("default") or {"type": "iot_device"}
    dtype = entry.get("type", "iot_device")
    device_ip = find_device_ip(flows)
    if device_ip is None:
        return {"capture": name, "error": "no private (LAN) device found in this capture"}
    dev_name = entry.get("name") or f"{name.replace('CTU-IoT-Malware-Capture-', 'iot23-m').replace('CTU-Honeypot-Capture-', 'iot23-h')}-device"
    cfg = build_config(flows, device_ip, dev_name, dtype)
    window = settings["detection"]["window_seconds"]

    t0, t1 = flows[0].start, max(f.start for f in flows)
    split = t0 + (t1 - t0) * train_fraction
    train = [f for f in flows if f.start < split and f.label != "Malicious"]
    test = [f for f in flows if f.start >= split]
    dev_train = [f for f in train if device_ip in (f.src_ip, f.dst_ip)]
    if len(dev_train) >= MIN_TRAIN_FLOWS:
        data = learn(train, build_inventory(train, cfg), window)
        mode = f"learned from {len(dev_train):,} benign flows"
    else:
        data = cold_baseline(dev_name, dtype, window)
        mode = f"cold start ({len(dev_train)} benign training flows: too few to learn from)"
    baseline = Baseline(data, generalize=generalize)

    inv = build_inventory(test, cfg)
    result = run_detection(test, inv, baseline, settings)
    min_rank = SEV_RANK[settings["alerts"]["min_severity"]]
    alertable = [f for f in result.findings if SEV_RANK[f.severity] >= min_rank]
    scores = score_flows(alertable, test, device_ip)
    risk = next((r for r in result.risks if r.ip == device_ip), None)
    vulns = analyse_vulns(flows, build_inventory(flows, cfg), vuln_rules)
    mal = [f for f in test if f.label == "Malicious" and device_ip in (f.src_ip, f.dst_ip)]
    hours = max((t1 - split) / 3600.0, 1e-9)
    summary = {
        "capture": name, "device": dev_name, "device_ip": device_ip, "device_type": dtype,
        "truth": "malicious" if any(f.label == "Malicious" for f in flows) else "benign", "profile": profile,
        "evaluable": bool(mal) if any(f.label == "Malicious" for f in flows) else True,
        "low_confidence": 0 < len(mal) < 10,
        "baseline": mode, "flows_read": len(flows), "train_flows": len(train), "test_flows": len(test),
        "test_malicious_flows": len(mal), "detail_labels": dict(Counter(f.detail for f in mal).most_common(6)),
        "test_hours": round(hours, 2), "findings": len(result.findings), "alertable_findings": len(alertable),
        "device_flagged": bool(alertable), "max_risk": risk.score if risk else 0, "risk_band": risk.band if risk else "low",
        "vulnerabilities": [v.as_dict() for v in vulns], "start": fmt_time(t0), "end": fmt_time(t1), **scores}
    if summary["truth"] == "benign":
        summary["false_alarms_per_day"] = round(len(alertable) / hours * 24, 1)
    summary["_objects"] = {"result": result, "baseline": baseline, "vulns": vulns}
    return summary


def run_all(root, settings: dict, only=None, **kw) -> list[dict]:
    cmap = load_capture_map()
    out = []
    for name, path in discover(root):
        if only and name not in only:
            continue
        out.append(run_capture(name, path, settings, cmap, **kw))
    return out


def overall(results: list[dict]) -> dict:
    ok = [r for r in results if "error" not in r]
    mal = [r for r in ok if r["truth"] == "malicious" and r.get("evaluable", True)]     # test half really has attack flows
    ben = [r for r in ok if r["truth"] == "benign"]
    skipped = [r["capture"] for r in ok if r["truth"] == "malicious" and not r.get("evaluable", True)]
    tp, fp, fn = (sum(r[k] for r in ok) for k in ("tp", "fp", "fn"))
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    return {"captures": len(ok), "not_evaluable": skipped, "malicious_captures": len(mal), "benign_captures": len(ben),
            "malicious_detected": sum(1 for r in mal if r["device_flagged"]),
            "benign_flagged": sum(1 for r in ben if r["device_flagged"]),
            "flow_precision": prec, "flow_recall": rec,
            "flow_f1": (2 * prec * rec / (prec + rec)) if prec and rec else None}


def _pct(v):
    return "n/a" if v is None else f"{v * 100:.1f}%"


def format_report(results: list[dict]) -> str:
    lines = ["IoT-23 evaluation (labelled traffic)", "=" * 100,
             f"{'CAPTURE':<30}{'TRUTH':<10}{'FLAGGED':<9}{'RISK':<6}{'PREC':<8}{'RECALL':<8}{'F1':<8}{'TTD(s)':<9}{'ALERTS':<8}BASELINE"]
    for r in results:
        if "error" in r:
            lines.append(f"{r['capture']:<30}ERROR: {r['error']}")
            continue
        if r["truth"] == "malicious" and not r.get("evaluable", True):
            lines.append(f"{r['capture']:<30}{'malicious':<10}NOT EVALUABLE: the test half has no attack flows "
                         f"({r['alertable_findings']} alerts there are false alarms)   {r['baseline']}")
            continue
        ttd = "-" if r["time_to_detect_s"] is None else f"{r['time_to_detect_s']:.0f}"
        lines.append(f"{r['capture']:<30}{r['truth']:<10}{'yes' if r['device_flagged'] else 'no':<9}{r['max_risk']:<6}"
                     f"{_pct(r['precision']):<8}{_pct(r['recall']):<8}{_pct(r['f1']):<8}{ttd:<9}{r['alertable_findings']:<8}{r['baseline']}"
                     + ("  [low confidence: <10 attack flows]" if r.get("low_confidence") else ""))
    o = overall(results)
    lines += ["-" * 100,
              f"Malicious captures detected (evaluable only): {o['malicious_detected']} / {o['malicious_captures']}    "
              f"Benign captures wrongly flagged: {o['benign_flagged']} / {o['benign_captures']}",
              f"Flow-level precision {_pct(o['flow_precision'])}, recall {_pct(o['flow_recall'])}, F1 {_pct(o['flow_f1'])}"]
    for r in results:
        if "error" in r:
            continue
        if r["truth"] == "benign":
            lines.append(f"  {r['capture']}: {r['alertable_findings']} alertable findings on benign traffic ({r.get('false_alarms_per_day', 0)} per day)")
        if r["vulnerabilities"]:
            top = ", ".join(sorted({f"{v['rule_id']} ({v['severity']})" for v in r["vulnerabilities"]}))
            lines.append(f"  {r['capture']}: vulnerability rules fired: {top}")
    return "\n".join(lines)


def save(results: list[dict], path) -> None:
    clean = [{k: v for k, v in r.items() if k != "_objects"} for r in results]
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"results": clean, "overall": overall(results)}, indent=2), encoding="utf-8")


def evaluate_dataset(root, settings: dict, out, only=None, max_flows: int | None = 300000, train_fraction: float = 0.5,
                     profile: str = "tuned", progress=None) -> list[dict]:
    """Run every capture under `root`, write one dashboard per capture plus iot23_results.json into `out`.
    Used by both the command line (`iot23`) and the browser console. `progress(i, total, name)` is called before each capture."""
    from .dashboard import write_dashboard            # imported here: dashboard.py does not need to know about IoT-23
    cmap = load_capture_map()
    items = [(n, p) for n, p in discover(root) if not only or n in only]
    out = Path(out)
    results = []
    for i, (name, path) in enumerate(items):
        if progress:
            progress(i, len(items), name)
        r = run_capture(name, path, settings, cmap, max_flows=max_flows, train_fraction=train_fraction, profile=profile)
        if "error" not in r:
            o = r["_objects"]
            dash = out / "dashboards" / f"{name}.html"
            write_dashboard(dash, o["result"], [], {}, o["baseline"], settings, None, title=f"IoT-23: {name} ({profile})",
                            vulns=o["vulns"], extras={"evaluation": r})
            r["dashboard"] = str(dash)
        results.append(r)
    if progress:
        progress(len(items), len(items), "")
    if results:
        save(results, out / "iot23_results.json")
    return results
