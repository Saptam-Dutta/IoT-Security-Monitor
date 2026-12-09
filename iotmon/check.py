"""Baseline comparison (preview of the detection engine - Phase 2 extends this).

Phase 1 covers the *destination* deviations, the ones the project scenario
hinges on. Phase 2 adds volume anomalies, beaconing analysis, risk scoring.

Alert-fatigue lesson: a device that talks to a new IP every 5 minutes must
produce ONE finding with a count, not 288 alerts a day. We therefore group by
(device, kind, peer, port) and keep first_seen / last_seen / count.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

from .baseline import Baseline, device_flows
from .flows import Flow
from .inventory import Device
from .net import scope


@dataclass
class Deviation:
    device: str
    device_type: str
    kind: str            # UNMANAGED_DEVICE | NEW_DESTINATION | NEW_PORT | UNEXPECTED_INBOUND
    direction: str
    peer: str
    port: int
    proto: str
    peer_scope: str
    count: int
    unanswered: int      # how many of those flows got no reply (blocked / probing)
    first_seen: float
    last_seen: float

    def first_iso(self) -> str:
        return datetime.fromtimestamp(self.first_seen, timezone.utc).strftime("%m-%d %H:%M")

    def describe(self) -> str:
        arrow = "->" if self.direction == "out" else "<-"
        return f"{arrow} {self.peer}:{self.port}/{self.proto} ({self.peer_scope})"


def find_deviations(flows: list[Flow], inventory: dict[str, Device], baseline: Baseline) -> list[Deviation]:
    grouped: dict[tuple, Deviation] = {}
    for v in device_flows(flows, inventory):
        d = v.device
        if d.role == "unknown":
            kind = "UNMANAGED_DEVICE"
        elif not baseline.has_type(d.type):
            continue
        elif baseline.knows_destination(d.type, v.direction, v.peer_ip, v.port, v.proto):
            continue
        elif v.direction == "in":
            kind = "UNEXPECTED_INBOUND"
        elif baseline.knows_peer(d.type, "out", v.peer_ip):
            kind = "NEW_PORT"             # known host, never-before-seen service
        else:
            kind = "NEW_DESTINATION"
        key = (d.name, kind, v.direction, v.peer_ip, v.port, v.proto)
        dev = grouped.get(key)
        if dev is None:
            grouped[key] = Deviation(d.name, d.type, kind, v.direction, v.peer_ip, v.port, v.proto,
                                     scope(v.peer_ip), 1, int(not v.answered), v.start, v.start)
        else:
            dev.count += 1
            dev.unanswered += int(not v.answered)
            dev.last_seen = max(dev.last_seen, v.start)
    return sorted(grouped.values(), key=lambda x: (x.first_seen, x.device))
