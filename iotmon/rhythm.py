"""Rhythm detector: "this device is using an ALLOWED destination in a way it never does".

The beacon detector only looks at destinations the baseline has never seen, so an attacker who hides
behind a server the device normally talks to (a camera calling its own vendor cloud, say) slips past it.
The tell-tale is the RHYTHM: the camera normally contacts its cloud every ~6 hours; malware polling that
same server every 5 minutes is dozens of times more frequent.

Rule: for a destination the baseline knows AND has a normal interval for, if the device now connects at
least `speedup` times more often (and at least `min_flows` times), report it.
"""
from collections import defaultdict
from dataclasses import dataclass

import numpy as np

from .baseline import Baseline, device_flows
from .inventory import Device
from .net import scope


@dataclass
class RhythmAnomaly:
    device: Device
    peer: str
    port: int
    proto: str
    peer_scope: str
    count: int
    first_seen: float
    last_seen: float
    detected_at: float
    observed_interval: float
    normal_interval: float
    speedup: float
    confidence: float


def detect_rhythm(flows, inventory: dict[str, Device], baseline: Baseline, settings: dict) -> list[RhythmAnomaly]:
    cfg = settings["detection"].get("rhythm", {})
    if not cfg.get("enabled", False):
        return []
    groups: dict[tuple, list] = defaultdict(list)
    for v in device_flows(flows, inventory):
        if v.direction == "out" and baseline.has_type(v.device.type):
            groups[(v.device.name, v.peer_ip, v.port, v.proto)].append(v)

    found = []
    for (name, peer, port, proto), views in groups.items():
        if len(views) < cfg["min_flows"]:
            continue
        dev = views[0].device
        normal = baseline.destination_interval(dev.type, "out", peer, port, proto)
        if not normal or normal < cfg.get("min_normal_s", 0):
            continue                                  # a 'normal rhythm' of a fraction of a second is a burst, not a poll                                  # unknown destination (beacon detector's job) or too rare to describe
        starts = np.array(sorted(v.start for v in views))
        observed = float(np.median(np.diff(starts)))
        if observed <= 0 or normal / observed < cfg["speedup"]:
            continue
        speedup = normal / observed
        found.append(RhythmAnomaly(
            device=dev, peer=peer, port=port, proto=proto, peer_scope=scope(peer), count=len(views),
            first_seen=float(starts[0]), last_seen=float(starts[-1]), detected_at=float(starts[cfg["min_flows"] - 1]),
            observed_interval=observed, normal_interval=normal, speedup=speedup,
            confidence=round(min(1.0, 0.5 + 0.1 * float(np.log2(speedup))), 3)))
    return sorted(found, key=lambda r: -r.speedup)
