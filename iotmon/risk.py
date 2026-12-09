"""Risk scoring: turn a device's findings into one 0-100 number you can rank.

Four independent signals, each 0..1 (how strong the evidence is):
    new_destination  talking to somewhere it never has
    beaconing        calling home on a timer
    volume           far more traffic than normal
    unauthorized     unanswered / unexpected connection attempts

    score = sum(weight * signal)  +  correlation bonus  (capped at 100)

Correlation bonus: one odd signal can be a false alarm; two or three
independent signals at once (say beaconing + scanning + a new server) is much
more likely a real compromise, so each extra strong signal adds points.
Unregistered devices are never scored below `unmanaged_floor`; devices that scan are never below `scan_floor`.
"""
from dataclasses import dataclass, field


@dataclass
class DeviceRisk:
    device: str
    ip: str
    mac: str
    type: str
    role: str
    managed: bool
    score: int
    band: str                      # low | medium | high | critical
    signals: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    finding_ids: list = field(default_factory=list)


def band_for(score: float, bands: dict) -> str:
    if score >= bands["critical"]:
        return "critical"
    if score >= bands["high"]:
        return "high"
    if score >= bands["medium"]:
        return "medium"
    return "low"


def score_devices(findings, inventory, settings) -> list[DeviceRisk]:
    cfg = settings["risk"]
    weights = cfg["weights"]
    risks = []
    for dev in inventory.values():
        if not dev.monitored:
            continue
        mine = [f for f in findings if f.device == dev.name]
        signals = {}
        for name in weights:
            miss = 1.0
            for f in mine:
                miss *= 1.0 - f.signals.get(name, 0.0)      # independent evidence combines
            signals[name] = round(1.0 - miss, 3)
        raw = sum(weights[k] * v for k, v in signals.items())
        strong = sum(1 for v in signals.values() if v >= cfg["strong_signal"])
        bonus = min(cfg["correlation_cap"], cfg["correlation_bonus"] * max(0, strong - 1))
        score = min(100, round(raw + bonus))
        if not dev.managed:
            score = max(score, cfg["unmanaged_floor"])
        if any(f.kind == "OUTBOUND_SCAN" or (f.kind == "UNAUTHORIZED_ATTEMPTS" and f.severity == "high") for f in mine):
            score = max(score, cfg.get("scan_floor", 70))      # a device that scans is hunting for its next victim
        sev_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        top = sorted(mine, key=lambda f: -sev_order[f.severity])[:3]
        risks.append(DeviceRisk(
            device=dev.name, ip=dev.ip, mac=dev.mac, type=dev.type, role=dev.role, managed=dev.managed,
            score=score, band=band_for(score, cfg["bands"]), signals=signals,
            reasons=[f.summary for f in top], finding_ids=[f.id for f in mine]))
    return sorted(risks, key=lambda r: (-r.score, r.device))
