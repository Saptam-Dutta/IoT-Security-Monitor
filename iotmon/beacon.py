"""C2 beaconing detector: "is this device calling home on a timer?"

Malware that has taken over a device phones its controller at regular
intervals to ask for orders. From the network that looks like:

    many short connections  +  to the SAME destination  +  on a steady rhythm
    +  each carrying a similar small amount of data.

IMPORTANT: a steady rhythm alone is NOT suspicious. A thermostat's MQTT check-in
is also periodic. What makes a beacon suspicious is a steady rhythm to a
destination the baseline has NEVER seen for that device type (novel_only).

Jitter: clever malware randomizes its timing a little. We tolerate that by
allowing a coefficient of variation (std / mean of the gaps) up to
`max_interval_cv`, and by ignoring gaps that are much longer than normal
(a missed beacon) so one dropped connection does not hide the pattern.
"""
from collections import defaultdict
from dataclasses import dataclass

import numpy as np

from .baseline import Baseline, device_flows
from .inventory import Device
from .net import scope


@dataclass
class Beacon:
    device: Device
    peer: str
    port: int
    proto: str
    peer_scope: str
    count: int
    first_seen: float
    last_seen: float
    detected_at: float        # when the min_flows-th repeat arrived (earliest a live system could say it)
    interval_median: float
    interval_cv: float
    avg_bytes: float
    answered_ratio: float
    confidence: float         # 0..1


def _cv(values: np.ndarray) -> float:
    mean = float(values.mean())
    return float(values.std() / mean) if mean > 0 else 0.0


def detect_beacons(flows, inventory: dict[str, Device], baseline: Baseline, settings: dict) -> list[Beacon]:
    cfg = settings["detection"]["beacon"]
    groups: dict[tuple, list] = defaultdict(list)
    for v in device_flows(flows, inventory):
        if v.direction == "out":
            groups[(v.device.name, v.peer_ip, v.port, v.proto)].append(v)

    beacons = []
    for (name, peer, port, proto), views in groups.items():
        if len(views) < cfg["min_flows"]:
            continue
        dev = views[0].device
        if (cfg["novel_only"] and baseline.has_type(dev.type)
                and baseline.knows_destination(dev.type, "out", peer, port, proto, exact=True)):
            continue                                      # known, legitimate rhythm
        if not baseline.has_type(dev.type) and scope(peer) != "external":
            continue          # no baseline (unregistered device): only an internet server is worth a beacon alert

        views.sort(key=lambda v: v.start)
        starts = np.array([v.start for v in views])
        gaps = np.diff(starts)
        median = float(np.median(gaps))
        if not (cfg["min_interval_s"] <= median <= cfg["max_interval_s"]):
            continue
        core = gaps[gaps <= 2.5 * median]                 # drop gaps caused by a missed beacon
        if len(core) < cfg["min_flows"] - 1:
            continue
        interval_cv = _cv(core)
        if interval_cv > cfg["max_interval_cv"]:
            continue
        sizes = np.array([v.sent for v in views], dtype=float)
        payload_cv = _cv(sizes)
        if payload_cv > cfg["max_payload_cv"]:
            continue

        # Confidence: regular timing + enough repeats + consistent size (+ bonus if it leaves the building)
        regularity = 1 - interval_cv / cfg["max_interval_cv"]
        volume = min(1.0, len(views) / 20)
        consistency = 1 - payload_cv / cfg["max_payload_cv"]
        external = scope(peer) == "external"
        confidence = min(1.0, 0.5 * regularity + 0.3 * volume + 0.2 * consistency + (0.1 if external else 0))

        beacons.append(Beacon(
            device=dev, peer=peer, port=port, proto=proto, peer_scope=scope(peer),
            count=len(views), first_seen=float(starts[0]), last_seen=float(starts[-1]),
            detected_at=float(starts[cfg["min_flows"] - 1]),
            interval_median=median, interval_cv=interval_cv, avg_bytes=float(sizes.mean()),
            answered_ratio=sum(v.answered for v in views) / len(views),
            confidence=round(confidence, 3),
        ))
    return sorted(beacons, key=lambda b: -b.confidence)
