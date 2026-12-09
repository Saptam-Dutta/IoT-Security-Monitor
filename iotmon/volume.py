"""Traffic-volume anomaly detector + the per-window time series the dashboard draws.

The baseline stored, per device type, how many bytes / connections a device
normally produces in a 5-minute window (mean, std, p99). A window is anomalous
when it exceeds a limit built from those numbers:

    limit = max( mean + sigma * std ,  p99 * multiplier ,  absolute floor )

Why three terms? Quiet devices (a thermostat) have a tiny std, so mean + 5*std
alone would alert on harmless blips; the p99 term and the floor stop that.
Consecutive anomalous windows are merged into one event (alert fatigue again).
"""
import math
from collections import Counter, defaultdict
from dataclasses import dataclass

import numpy as np

from .baseline import Baseline, device_flows
from .inventory import Device


@dataclass
class Series:
    """Per-device counts per time window (for detection and for dashboard charts)."""
    t0: float
    window: int
    n: int
    bytes_out: dict[str, np.ndarray]
    flows: dict[str, np.ndarray]
    novel: dict[str, np.ndarray]                  # connections outside the baseline
    peer_bytes: dict[tuple[str, int], Counter]    # (device, window) -> bytes per peer


@dataclass
class VolumeAnomaly:
    device: Device
    metric: str                  # bytes_out | flows
    first_window: float          # epoch seconds, start of first anomalous window
    last_window_end: float
    windows: int
    peak_value: float
    threshold: float
    top_peer: str | None
    top_peer_bytes: int

    @property
    def peak_ratio(self) -> float:
        return self.peak_value / self.threshold if self.threshold else float("inf")


def build_series(flows, inventory: dict[str, Device], baseline: Baseline | None, window: int = 300) -> Series | None:
    flows = list(flows)
    if not flows:
        return None
    t0 = min(f.start for f in flows)
    t1 = max(f.end for f in flows)
    n = max(1, math.ceil((t1 - t0) / window))
    bytes_out: dict[str, np.ndarray] = {}
    count: dict[str, np.ndarray] = {}
    novel: dict[str, np.ndarray] = {}
    peer_bytes: dict[tuple[str, int], Counter] = defaultdict(Counter)
    for v in device_flows(flows, inventory):
        name = v.device.name
        for d in (bytes_out, count, novel):
            d.setdefault(name, np.zeros(n))
        w = min(int((v.start - t0) // window), n - 1)
        bytes_out[name][w] += v.sent
        count[name][w] += 1
        peer_bytes[(name, w)][v.peer_ip] += v.sent
        if (baseline is not None and v.device.role == "iot" and baseline.has_type(v.device.type)
                and not baseline.knows_destination(v.device.type, v.direction, v.peer_ip, v.port, v.proto)):
            novel[name][w] += 1
    return Series(t0, window, n, bytes_out, count, novel, peer_bytes)


def threshold(stats: dict, metric: str, settings: dict) -> float:
    cfg = settings["detection"]["volume"]
    return max(stats["mean"] + cfg["sigma"] * stats["std"],
               stats["p99"] * cfg["p99_multiplier"],
               cfg["floor"][metric])


def detect_volume(series: Series | None, inventory: dict[str, Device], baseline: Baseline, settings: dict) -> list[VolumeAnomaly]:
    if series is None:
        return []
    anomalies: list[VolumeAnomaly] = []
    for dev in inventory.values():
        if dev.role != "iot" or not baseline.has_type(dev.type):
            continue
        for metric in settings["detection"]["volume"]["metrics"]:
            arr = (series.bytes_out if metric == "bytes_out" else series.flows).get(dev.name)
            if arr is None:
                continue
            limit = threshold(baseline.types[dev.type]["volume"][metric], metric, settings)
            hot = np.where(arr > limit)[0]
            if len(hot) == 0:
                continue
            # merge windows that are adjacent (allow one quiet window between)
            groups, current = [], [int(hot[0])]
            for w in hot[1:]:
                if w - current[-1] <= 2:
                    current.append(int(w))
                else:
                    groups.append(current)
                    current = [int(w)]
            groups.append(current)
            for g in groups:
                peers: Counter = Counter()
                for w in g:
                    peers.update(series.peer_bytes.get((dev.name, w), {}))
                top = peers.most_common(1)
                anomalies.append(VolumeAnomaly(
                    device=dev, metric=metric,
                    first_window=series.t0 + g[0] * series.window,
                    last_window_end=series.t0 + (g[-1] + 1) * series.window,
                    windows=len(g), peak_value=float(arr[g].max()), threshold=float(limit),
                    top_peer=top[0][0] if top else None, top_peer_bytes=int(top[0][1]) if top else 0,
                ))
    return anomalies
