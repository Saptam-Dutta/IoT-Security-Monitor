"""Detection thresholds, risk weights and alert rules (config/settings.yaml).

Every number a detector uses lives here, not in the code, so you can tune the
system without editing Python. Anything missing from the YAML file falls back
to the defaults below, so an old or partial settings file still works.
"""
import copy
from pathlib import Path

import yaml

DEFAULT_SETTINGS_PATH = Path(__file__).resolve().parent.parent / "config" / "settings.yaml"

DEFAULTS = {
    "detection": {
        "window_seconds": 300,
        "beacon": {
            "min_flows": 6,            # need at least this many repeats to call it a beacon
            "max_interval_cv": 0.35,   # timing variation allowed (jitter tolerance)
            "min_interval_s": 20,
            "max_interval_s": 7200,
            "max_payload_cv": 0.6,     # beacons send near-identical sized messages
            "novel_only": True,        # ignore destinations the baseline already knows
        },
        "volume": {
            "metrics": ["bytes_out", "flows"],
            "sigma": 5.0,              # threshold = max(mean + sigma*std, p99*multiplier, floor)
            "p99_multiplier": 1.5,
            "floor": {"bytes_out": 10000, "flows": 8},
        },
        "rhythm": {
            "enabled": True,           # catches malware hiding behind a destination the device normally uses
            "min_flows": 6,
            "speedup": 4.0,            # alert when connections to a KNOWN destination are this many times more frequent
        },
        "probe": {"min_targets": 3},
        "scan": {"min_external_peers": 8},   # this many never-seen internet hosts = worm-style scanning   # unanswered internal targets before it counts as a scan
    },
    "risk": {
        "weights": {"new_destination": 35, "beaconing": 30, "volume": 25, "unauthorized": 10},
        "strong_signal": 0.5,          # a signal at or above this counts as "strong"
        "correlation_bonus": 15,       # added per extra strong signal (independent evidence)
        "correlation_cap": 30,
        "scan_floor": 70,              # a device that scans (internal sweep or internet-wide) is never lower than this
        "unmanaged_floor": 70,         # an unregistered device is never lower than this
        "unauthorized_saturation": 4,  # this many unanswered attempts = full strength
        "bands": {"medium": 40, "high": 70, "critical": 85},
    },
    "alerts": {
        "min_severity": "medium",      # low | medium | high | critical
        "dedupe_seconds": 3600,
        "severity_overrides": {},      # e.g. {NEW_PORT: low}
        "channels": {
            "console": {"enabled": True},
            "file": {"enabled": True, "path": "data/alerts.jsonl"},
            "webhook": {"enabled": False, "url": "", "payload_key": "text", "timeout": 5},
            "email": {
                "enabled": False, "smtp_host": "smtp.example.com", "smtp_port": 587,
                "starttls": True, "username_env": "IOTMON_SMTP_USER",
                "password_env": "IOTMON_SMTP_PASS", "from": "iotmon@example.com",
                "to": ["security@example.com"], "min_severity": "high",
            },
        },
    },
    "response": {
        "auto_quarantine": False,      # True = write isolation scripts automatically
        "quarantine_min_score": 70,
        "method": "iptables",          # iptables | nftables | windows
        "state_file": "data/quarantine.json",
        "script_dir": "data/quarantine",
    },
}


def _merge(base: dict, over: dict) -> dict:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load_settings(path=None) -> dict:
    settings = copy.deepcopy(DEFAULTS)
    p = Path(path) if path else DEFAULT_SETTINGS_PATH
    if p.exists():
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        _merge(settings, raw)
    return settings
