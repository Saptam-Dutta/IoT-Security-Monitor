"""Detection engine: runs every detector and merges the results into Findings.

Detectors:   check.py (new destination / port / inbound / unmanaged)
             beacon.py (C2 beaconing)      volume.py (traffic spikes)

A Finding is one human-sized thing to look at, for example "thermostat-07 is
beaconing to 203.0.113.50". Noisy raw deviations are folded together:
  * a beacon replaces the plain "new destination" finding for the same server
  * unanswered attempts at several internal hosts become ONE "scan" finding
  * unregistered devices become ONE finding per device
Each finding carries `signals` (0..1 strengths) that risk.py turns into a score.
"""
import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .baseline import Baseline
from .beacon import detect_beacons
from .rhythm import detect_rhythm
from .check import find_deviations
from .flows import Flow
from .inventory import Device
from .risk import DeviceRisk, score_devices
from .volume import Series, build_series, detect_volume

SEVERITIES = ["low", "medium", "high", "critical"]
SEV_RANK = {s: i + 1 for i, s in enumerate(SEVERITIES)}


def fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M")


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


@dataclass
class Finding:
    id: str
    kind: str            # BEACONING | RHYTHM_ANOMALY | OUTBOUND_SCAN | NEW_DESTINATION | NEW_PORT | UNAUTHORIZED_ATTEMPTS |
                         # UNEXPECTED_INBOUND | UNMANAGED_DEVICE | VOLUME_ANOMALY
    severity: str        # low | medium | high | critical
    device: str
    device_ip: str
    device_type: str
    peer: str            # destination (or source) IP(s); "" if not applicable
    port: int | None
    proto: str
    peer_scope: str      # internal | external | mixed | ""
    first_seen: float
    last_seen: float
    detected_at: float   # earliest moment a live system could have raised this
    count: int
    summary: str
    signals: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)

    def destination(self) -> str:
        if not self.peer:
            return "-"
        return f"{self.peer}:{self.port}/{self.proto}" if self.port else self.peer


@dataclass
class DetectionResult:
    flows: list[Flow]
    inventory: dict[str, Device]
    findings: list[Finding]
    risks: list[DeviceRisk]
    series: Series | None
    t0: float
    t1: float


def _id(device, kind, peer, port) -> str:
    return hashlib.sha1(f"{device}|{kind}|{peer}|{port}".encode()).hexdigest()[:8]


def run_detection(flows: list[Flow], inventory: dict[str, Device], baseline: Baseline, settings: dict) -> DetectionResult:
    rcfg = settings["risk"]
    sat = rcfg["unauthorized_saturation"]
    overrides = settings["alerts"].get("severity_overrides", {})
    by_name = {d.name: d for d in inventory.values()}
    findings: list[Finding] = []

    def add(kind, severity, dev, peer, port, proto, scope_, first, last, detected, count, summary, signals, evidence=None):
        findings.append(Finding(
            id=_id(dev.name, kind, peer, port), kind=kind, severity=overrides.get(kind, severity),
            device=dev.name, device_ip=dev.ip, device_type=dev.type, peer=peer, port=port, proto=proto,
            peer_scope=scope_, first_seen=first, last_seen=last, detected_at=detected, count=count,
            summary=summary, signals=signals, evidence=evidence or {}))

    # ---- C2 beaconing ---------------------------------------------------
    beacons = detect_beacons(flows, inventory, baseline, settings)
    beacon_keys = {(b.device.name, b.peer, b.port, b.proto) for b in beacons}
    for b in beacons:
        d = b.device
        jitter = b.interval_cv * 100
        novel = "NEW " if settings["detection"]["beacon"]["novel_only"] else ""
        add("BEACONING", "critical" if b.peer_scope == "external" else "high", d, b.peer, b.port, b.proto,
            b.peer_scope, b.first_seen, b.last_seen, b.detected_at, b.count,
            f"{d.name} ({d.ip}) is beaconing to {novel}{b.peer_scope} server {b.peer}:{b.port}/{b.proto}: "
            f"{b.count} connections, about every {b.interval_median:.0f} s (timing variation {jitter:.0f}%)",
            {"beaconing": b.confidence, "new_destination": 1.0 if b.answered_ratio > 0.5 else 0.8},
            {"interval_median_s": round(b.interval_median, 1), "interval_cv": round(b.interval_cv, 3),
             "avg_bytes": round(b.avg_bytes), "confidence": b.confidence, "peers": [b.peer]})

    # ---- known destination, abnormal rhythm (malware hiding behind an allowed server) ----
    for r in detect_rhythm(flows, inventory, baseline, settings):
        d = r.device

        def every(sec):
            return f"{sec / 3600:.1f} h" if sec >= 3600 else f"{sec:.0f} s"
        add("RHYTHM_ANOMALY", "high" if r.peer_scope == "external" else "medium", d, r.peer, r.port, r.proto,
            r.peer_scope, r.first_seen, r.last_seen, r.detected_at, r.count,
            f"{d.name} ({d.ip}) is contacting {r.peer_scope} destination {r.peer}:{r.port}/{r.proto} every "
            f"{every(r.observed_interval)}, {r.speedup:.0f}x more often than normal for {d.type} devices "
            f"(normally every {every(r.normal_interval)}); a known server being used like a C2 channel",
            {"beaconing": r.confidence},
            {"observed_interval_s": round(r.observed_interval, 1), "normal_interval_s": round(r.normal_interval, 1),
             "speedup": round(r.speedup, 1), "peers": [r.peer]})

    # ---- deviations from the baseline -----------------------------------
    unmanaged, probes, inbound = defaultdict(list), defaultdict(list), defaultdict(list)
    fan: dict[str, list] = defaultdict(list)

    def emit_new_destination(dv, d):
        strength = 1.0 if dv.peer_scope == "external" and dv.unanswered < dv.count else 0.8 if dv.peer_scope == "external" else 0.6
        add("NEW_DESTINATION", "high" if dv.peer_scope == "external" else "medium", d, dv.peer, dv.port,
            dv.proto, dv.peer_scope, dv.first_seen, dv.last_seen, dv.first_seen, dv.count,
            f"{d.name} ({d.ip}) contacted NEW {dv.peer_scope} destination {dv.peer}:{dv.port}/{dv.proto} "
            f"- never seen for {d.type} devices ({dv.count} connection{'s' if dv.count != 1 else ''})",
            {"new_destination": strength})

    for dv in find_deviations(flows, inventory, baseline):
        d = by_name[dv.device]
        if dv.kind == "UNMANAGED_DEVICE":
            unmanaged[dv.device].append(dv)
        elif dv.kind in ("NEW_DESTINATION", "NEW_PORT") and (dv.device, dv.peer, dv.port, dv.proto) in beacon_keys:
            continue                                            # already reported as a beacon
        elif dv.kind == "UNEXPECTED_INBOUND":
            inbound[(dv.device, dv.peer)].append(dv)
        elif dv.peer_scope == "internal" and dv.unanswered == dv.count:
            probes[dv.device].append(dv)                        # tried, nobody answered
        elif dv.kind == "NEW_DESTINATION" and dv.peer_scope == "external":
            fan[dv.device].append(dv)                           # decided below: one server, or a scan of many?
        elif dv.kind == "NEW_DESTINATION":
            emit_new_destination(dv, d)
        else:   # NEW_PORT, answered
            add("NEW_PORT", "medium", d, dv.peer, dv.port, dv.proto, dv.peer_scope, dv.first_seen, dv.last_seen,
                dv.first_seen, dv.count,
                f"{d.name} ({d.ip}) used a NEW service {dv.peer}:{dv.port}/{dv.proto} on a host it already talks to",
                {"new_destination": 0.5})

    min_peers = settings["detection"].get("scan", {}).get("min_external_peers", 8)
    for name, dvs in fan.items():
        d = by_name[name]
        peers = sorted({x.peer for x in dvs})
        if len(peers) < min_peers:
            for dv in dvs:
                emit_new_destination(dv, d)
            continue
        # Many different never-seen internet hosts: ONE worm-style scan finding instead of dozens of alerts.
        ports = sorted({x.port for x in dvs})
        first_by_peer: dict[str, float] = {}                    # one pass (was one pass PER peer: very slow on real, large captures)
        for x in dvs:
            if x.peer not in first_by_peer or x.first_seen < first_by_peer[x.peer]:
                first_by_peer[x.peer] = x.first_seen
        first_seen_by_peer = sorted(first_by_peer.values())
        attempts = sum(x.count for x in dvs)
        unanswered = sum(x.unanswered for x in dvs)
        attempts_all = sum(x.count for x in dvs)
        if unanswered < settings["detection"].get("scan", {}).get("min_unanswered_ratio", 0.0) * attempts_all:
            for dv in dvs:                                      # mostly answered = servers that WANTED to talk: not a scan
                emit_new_destination(dv, d)
            continue
        add("OUTBOUND_SCAN", "critical", d, ", ".join(peers[:3]) + (" ..." if len(peers) > 3 else ""), ports[0] if len(ports) == 1 else None,
            dvs[0].proto, "external", min(x.first_seen for x in dvs), max(x.last_seen for x in dvs),
            first_seen_by_peer[min_peers - 1], attempts,
            f"{d.name} ({d.ip}) probed {len(peers)} different never-seen internet hosts on port"
            f"{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports[:4]))} ({unanswered} of {attempts} attempts unanswered): "
            f"worm-style scanning, typical of a Mirai-type infection looking for more victims",
            {"new_destination": 1.0, "unauthorized": min(1.0, unanswered / (sat * 4))},
            {"peers": peers[:300], "distinct_hosts": len(peers), "ports": ports[:8], "attempts": attempts})

    for name, dvs in probes.items():
        d = by_name[name]
        targets = sorted({(x.peer, x.port) for x in dvs})
        hosts = sorted({x.peer for x in dvs})
        attempts = sum(x.count for x in dvs)
        scan = len(targets) >= settings["detection"]["probe"]["min_targets"]
        ports_by_host: dict[str, list] = {}
        for h, p in targets:
            ports_by_host.setdefault(h, []).append(str(p))
        listing = ", ".join(f"{h} ({'/'.join(ports_by_host[h])})" for h in hosts)
        add("UNAUTHORIZED_ATTEMPTS", "high" if scan else "medium", d, ", ".join(hosts), None, "tcp", "internal",
            min(x.first_seen for x in dvs), max(x.last_seen for x in dvs), min(x.first_seen for x in dvs), attempts,
            f"{d.name} ({d.ip}) made {attempts} unanswered connection attempts to internal hosts {listing}"
            + (" - looks like a lateral-movement scan" if scan else ""),
            {"unauthorized": min(1.0, attempts / sat), "new_destination": 0.6},
            {"peers": hosts, "targets": [f"{h}:{p}" for h, p in targets]})

    for (name, peer), dvs in inbound.items():
        d = by_name[name]
        count = sum(x.count for x in dvs)
        answered = sum(x.count - x.unanswered for x in dvs)
        external = dvs[0].peer_scope == "external"
        ports = sorted({x.port for x in dvs})
        severity = ("critical" if external else "high") if answered else ("medium" if external else "low")
        add("UNEXPECTED_INBOUND", severity, d, peer, ports[0] if len(ports) == 1 else None, dvs[0].proto,
            dvs[0].peer_scope, min(x.first_seen for x in dvs), max(x.last_seen for x in dvs),
            min(x.first_seen for x in dvs), count,
            f"{peer} ({dvs[0].peer_scope}) tried to connect INTO {d.name} ({d.ip}) on port"
            f"{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}: {count} attempt{'s' if count != 1 else ''}, "
            + ("the device ANSWERED" if answered else "no reply"),
            {"unauthorized": 1.0 if answered else min(1.0, count / sat)}, {"peers": [peer]})

    for name, dvs in unmanaged.items():
        d = by_name[name]
        add("UNMANAGED_DEVICE", "high", d, "", None, "", "", min(x.first_seen for x in dvs),
            max(x.last_seen for x in dvs), min(x.first_seen for x in dvs), sum(x.count for x in dvs),
            f"UNREGISTERED device {d.ip} (MAC {d.mac}, vendor {d.vendor}) is on the IoT network and is not in the "
            f"asset register ({d.flows_out + d.flows_in} conversations)", {}, {"mac": d.mac})

    # ---- traffic volume --------------------------------------------------
    series = build_series(flows, inventory, baseline, settings["detection"]["window_seconds"])
    for v in detect_volume(series, inventory, baseline, settings):
        d = v.device
        if v.metric == "bytes_out":
            where = f", mostly to {v.top_peer}" if v.top_peer else ""
            text = (f"{d.name} ({d.ip}) sent {fmt_bytes(v.peak_value)} in 5 minutes "
                    f"(alert limit {fmt_bytes(v.threshold)}){where}")
        else:
            text = f"{d.name} ({d.ip}) opened {v.peak_value:.0f} connections in 5 minutes (alert limit {v.threshold:.0f})"
        add("VOLUME_ANOMALY", "high" if v.peak_ratio >= 3 else "medium", d, v.top_peer or "", None, "",
            "", v.first_window, v.last_window_end, v.first_window + settings["detection"]["window_seconds"],
            v.windows, text, {"volume": min(1.0, 0.5 + 0.25 * (v.peak_ratio - 1))},
            {"metric": v.metric, "peak": v.peak_value, "limit": round(v.threshold, 1), "ratio": round(v.peak_ratio, 1),
             "peers": [v.top_peer] if v.top_peer else []})

    # Bytes AND connection-count spikes toward the same server are one story as well.
    seen_vol = {}
    for f in [f for f in findings if f.kind == "VOLUME_ANOMALY"]:
        key = (f.device, f.peer)
        if key in seen_vol and f.peer:
            keep = seen_vol[key]
            keep.summary += f"; also: {f.summary.split(') ', 1)[-1]}"
            keep.signals["volume"] = max(keep.signals.get("volume", 0), f.signals.get("volume", 0))
            keep.first_seen = min(keep.first_seen, f.first_seen)
            keep.detected_at = min(keep.detected_at, f.detected_at)
            findings.remove(f)
        else:
            seen_vol[key] = f

    # A big upload to a brand-new server is ONE story: fold the "new destination" finding into the volume one.
    for vf in [f for f in findings if f.kind == "VOLUME_ANOMALY" and f.peer]:
        twins = [f for f in findings if f.kind == "NEW_DESTINATION" and f.device == vf.device and f.peer == vf.peer]
        if twins:
            vf.signals["new_destination"] = max(t.signals.get("new_destination", 0) for t in twins)
            vf.summary += f"; {vf.peer} is a destination never seen for {vf.device_type} devices"
            vf.evidence["new_destination"] = True
            findings[:] = [f for f in findings if f not in twins]

    findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.first_seen, f.device))
    t0 = min((f.start for f in flows), default=0.0)
    t1 = max((f.end for f in flows), default=0.0)
    return DetectionResult(flows, inventory, findings, score_devices(findings, inventory, settings), series, t0, t1)
