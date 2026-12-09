"""Behavioral baselines: "what does NORMAL look like for this kind of device?"

One baseline per DEVICE TYPE (all thermostats share one), learned from a
capture of known-good traffic. A baseline answers four questions:

  1. WHO does it talk to?     -> allowed destinations (peer, port, protocol, direction)
  2. HOW MUCH does it talk?   -> volume stats per 5-minute window
  3. WHEN / how regularly?    -> inter-flow interval per destination
  4. Does it ever go online?  -> internal-only vs. internet-facing

Saved as plain JSON so you can read it, diff it and put it in your report.

IMPORTANT caveat for your viva: if the training capture already contains a
compromised device, the attacker's behavior becomes "normal" (baseline
poisoning). Always learn from a period you have reason to trust.
"""
import json
import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import numpy as np

from .flows import Flow
from .inventory import Device
from .net import scope

WINDOW_SECONDS = 300          # 5-minute buckets for volume statistics
MIN_WINDOWS_HIGH_CONFIDENCE = 288   # 24 h of 5-minute windows


def prefix16(ip: str) -> str:
    """'52.216.100.131' -> '52.216' (the /16 network, a rough stand-in for 'same cloud provider block')."""
    return ".".join(ip.split(".")[:2])


@dataclass
class DeviceFlow:
    """A flow seen from ONE device's point of view."""
    device: Device
    direction: str        # "out" = device started it, "in" = someone contacted the device
    peer_ip: str
    port: int             # the service port (responder side)
    proto: str
    start: float
    sent: int             # bytes the device sent
    received: int         # bytes the device received
    answered: bool
    flow: Flow


def device_flows(flows, inventory: dict[str, Device]) -> Iterator[DeviceFlow]:
    """Re-express each flow once per monitored device taking part in it."""
    for f in flows:
        src, dst = inventory.get(f.src_ip), inventory.get(f.dst_ip)
        if src and src.monitored:
            yield DeviceFlow(src, "out", f.dst_ip, f.dst_port, f.proto, f.start,
                             f.bytes_fwd, f.bytes_rev, f.answered, f)
        if dst and dst.monitored:
            yield DeviceFlow(dst, "in", f.src_ip, f.dst_port, f.proto, f.start,
                             f.bytes_rev, f.bytes_fwd, f.answered, f)


def _stats(values: np.ndarray) -> dict:
    return {
        "mean": round(float(values.mean()), 2),
        "std": round(float(values.std()), 2),
        "p95": round(float(np.percentile(values, 95)), 2),
        "p99": round(float(np.percentile(values, 99)), 2),
        "max": round(float(values.max()), 2),
        "active_fraction": round(float((values > 0).mean()), 4),
    }


def learn(flows: list[Flow], inventory: dict[str, Device], window: int = WINDOW_SECONDS) -> dict:
    """Build a baseline dict from known-good flows."""
    views = [v for v in device_flows(flows, inventory) if v.device.role == "iot"]
    t0 = min(f.start for f in flows)
    t1 = max(f.end for f in flows)
    n_win = max(1, math.ceil((t1 - t0) / window))

    names_by_type: dict[str, set[str]] = defaultdict(set)
    series: dict[str, dict[str, np.ndarray]] = {}
    peers_in_window: dict[tuple[str, int], set[str]] = defaultdict(set)
    dests: dict[tuple, dict] = {}

    for v in views:
        d = v.device
        names_by_type[d.type].add(d.name)
        s = series.setdefault(d.name, {m: np.zeros(n_win) for m in ("bytes_out", "bytes_in", "flows", "peers")})
        w = min(int((v.start - t0) // window), n_win - 1)
        s["bytes_out"][w] += v.sent
        s["bytes_in"][w] += v.received
        s["flows"][w] += 1
        peers_in_window[(d.name, w)].add(v.peer_ip)

        key = (d.type, v.direction, v.peer_ip, v.port, v.proto)
        entry = dests.setdefault(key, {"flows": 0, "answered": 0, "starts": defaultdict(list)})
        entry["flows"] += 1
        entry["answered"] += int(v.answered)
        entry["starts"][d.name].append(v.start)

    for (name, w), peers in peers_in_window.items():
        series[name]["peers"][w] = len(peers)

    types = {}
    for dtype, names in sorted(names_by_type.items()):
        pooled = {m: np.concatenate([series[n][m] for n in sorted(names)])
                  for m in ("bytes_out", "bytes_in", "flows", "peers")}
        destinations = []
        for (t, direction, peer, port, proto), e in sorted(dests.items()):
            if t != dtype:
                continue
            gaps = np.concatenate([np.diff(sorted(s)) for s in e["starts"].values() if len(s) > 1] or [np.array([])])
            dest = {
                "direction": direction, "peer": peer, "port": port, "proto": proto,
                "scope": scope(peer), "flows": e["flows"],
                "answered_ratio": round(e["answered"] / e["flows"], 3),
                "devices_seen": len(e["starts"]),
            }
            if len(gaps) >= 3:   # enough repeats to describe the rhythm
                dest["interval_median_s"] = round(float(np.median(gaps)), 1)
                dest["interval_cv"] = round(float(gaps.std() / gaps.mean()), 3)
            destinations.append(dest)
        outbound_ext = [d for d in destinations if d["direction"] == "out" and d["scope"] == "external"]
        types[dtype] = {
            "devices": sorted(names),
            "windows_observed": int(len(pooled["flows"]) / len(names)),
            "internet_facing": bool(outbound_ext),
            "destinations": destinations,
            "volume": {m: _stats(a) for m, a in pooled.items()},
        }

    span_h = (t1 - t0) / 3600
    return {
        "meta": {
            "learned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "capture_start": t0, "capture_end": t1,
            "training_hours": round(span_h, 2),
            "window_seconds": window,
            "confidence": "high" if n_win >= MIN_WINDOWS_HIGH_CONFIDENCE else "low (train on >= 24 h)",
        },
        "types": types,
    }


class Baseline:
    """Read-side wrapper with the lookups the detector needs."""

    def __init__(self, data: dict, generalize: bool = False, fanout_min: int = 5):
        """generalize=True makes "known destination" mean more than an exact IP, for real internet traffic where
        cloud/CDN/NTP-pool servers rotate: (a) an address in a /16 the device already used on that service is known;
        (b) a service the device used with >= fanout_min different internet servers in training (NTP pool, cloud
        HTTPS) is a "fan-out" service, where a new server is normal. Off by default (exact-IP matching)."""
        self.data = data
        self.generalize = generalize
        self.types = data["types"]
        self._prefixes: dict[str, set] = {}
        self._fanout: dict[str, set] = {}
        for t, p in self.types.items():
            peers_by_service: dict[tuple, set] = {}
            prefixes = set()
            for d in p["destinations"]:
                if d["direction"] != "out" or d["scope"] != "external":
                    continue
                peers_by_service.setdefault((d["port"], d["proto"]), set()).add(d["peer"])
                prefixes.add((d["port"], d["proto"], prefix16(d["peer"])))
            self._prefixes[t] = prefixes
            self._fanout[t] = {s for s, peers in peers_by_service.items() if len(peers) >= fanout_min}
        self._known = {
            t: {(d["direction"], d["peer"], d["port"], d["proto"]) for d in p["destinations"]}
            for t, p in self.types.items()
        }
        self._interval = {
            (t, d["direction"], d["peer"], d["port"], d["proto"]): d.get("interval_median_s")
            for t, p in self.types.items() for d in p["destinations"]
        }
        self._known_peers = {
            t: {(d["direction"], d["peer"]) for d in p["destinations"]} for t, p in self.types.items()
        }

    @classmethod
    def load(cls, path) -> "Baseline":
        return cls(json.loads(Path(path).read_text()))

    @staticmethod
    def save(data: dict, path) -> None:
        Path(path).write_text(json.dumps(data, indent=2))

    def has_type(self, dtype: str) -> bool:
        return dtype in self.types

    def knows_destination(self, dtype: str, direction: str, peer: str, port: int, proto: str, exact: bool = False) -> bool:
        if (direction, peer, port, proto) in self._known.get(dtype, ()):
            return True
        if exact or not self.generalize or direction != "out" or scope(peer) != "external":
            return False
        return ((port, proto) in self._fanout.get(dtype, ())
                or (port, proto, prefix16(peer)) in self._prefixes.get(dtype, ()))

    def destination_interval(self, dtype: str, direction: str, peer: str, port: int, proto: str):
        """Normal gap (seconds) between connections to a known destination, or None if it was too rare to tell."""
        return self._interval.get((dtype, direction, peer, port, proto))

    def knows_peer(self, dtype: str, direction: str, peer: str) -> bool:
        return (direction, peer) in self._known_peers.get(dtype, ())
