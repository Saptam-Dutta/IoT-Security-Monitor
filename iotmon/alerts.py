"""Configurable alerting: findings -> alerts -> channels (console, file, webhook, email).

What the facilities / security team needs in an alert is: WHICH device, WHAT it
did, WHERE it connected, WHEN, and WHAT TO DO. Every alert built here carries
the device name + IP and the destination IP.

Design points (all driven by config/settings.yaml):
  * min_severity   : drop anything below this level (global, and per channel)
  * dedupe_seconds : do not repeat the same alert inside this window; a worse
                     severity always gets through (escalation)
  * one failing channel never stops the others (a down webhook must not
    swallow the email) - errors are collected in `manager.errors`
Passwords are never stored in the config file: email credentials are read
from environment variables whose NAMES are in the config.
"""
import json
import os
import smtplib
import urllib.request
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from pathlib import Path

from .detect import SEV_RANK, Finding, fmt_time
from .mitre import techniques_for


@dataclass
class Alert:
    id: str
    time: float
    severity: str
    kind: str
    device: str
    device_ip: str
    destination: str
    title: str
    message: str
    finding_id: str
    channels: list = field(default_factory=list)
    techniques: list = field(default_factory=list)       # MITRE ATT&CK techniques (see mitre.py)


def build_alert(f: Finding) -> Alert:
    title = f"[{f.severity.upper()}] {f.kind.replace('_', ' ').title()}: {f.device} ({f.device_ip})"
    lines = [
        title,
        f"What:        {f.summary}",
        f"Destination: {f.destination()}" + (f" ({f.peer_scope})" if f.peer_scope else ""),
        f"When:        {fmt_time(f.first_seen)} UTC, {f.count} event{'s' if f.count != 1 else ''}"
        + (f" (detected {fmt_time(f.detected_at)} UTC)" if f.detected_at > f.first_seen + 60 else ""),
    ]
    techs = techniques_for(f)
    if techs:
        lines.append("ATT&CK:      " + "; ".join(f"{t['id']} {t['name']} ({t['tactic']})" for t in techs))
    if SEV_RANK[f.severity] >= SEV_RANK["high"] and f.kind != "UNMANAGED_DEVICE":
        lines.append(f"Action:      isolate {f.device}: python -m iotmon isolate {f.device}")
    elif f.kind == "UNMANAGED_DEVICE":
        lines.append(f"Action:      find and identify the device with MAC {f.evidence.get('mac', '?')}, "
                     f"then register or remove it")
    return Alert(id=f"A-{f.id}", time=f.first_seen, severity=f.severity, kind=f.kind, device=f.device,
                 device_ip=f.device_ip, destination=f.destination(), title=title,
                 message="\n".join(lines), finding_id=f.id, techniques=techs)


# ---- channels -----------------------------------------------------------------
class Channel:
    name = "channel"

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.min_rank = SEV_RANK[cfg.get("min_severity", "low")]

    def send(self, alert: Alert) -> None:
        raise NotImplementedError


class ConsoleChannel(Channel):
    name = "console"

    def send(self, alert):
        print(alert.message + "\n", flush=True)


class FileChannel(Channel):
    name = "file"

    def send(self, alert):
        path = Path(self.cfg.get("path", "data/alerts.jsonl"))
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(alert)) + "\n")


class WebhookChannel(Channel):
    """Slack / Teams / Discord style incoming webhook: POST {"text": "..."}."""
    name = "webhook"

    def send(self, alert):
        key = self.cfg.get("payload_key", "text")
        req = urllib.request.Request(
            self.cfg["url"], data=json.dumps({key: alert.message}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.cfg.get("timeout", 5)):
            pass


class EmailChannel(Channel):
    name = "email"

    def send(self, alert):
        c = self.cfg
        msg = EmailMessage()
        msg["Subject"] = alert.title
        msg["From"] = c["from"]
        msg["To"] = ", ".join(c["to"])
        msg.set_content(alert.message)
        with smtplib.SMTP(c["smtp_host"], c.get("smtp_port", 587), timeout=10) as smtp:
            if c.get("starttls", True):
                smtp.starttls()
            user, pw = os.environ.get(c.get("username_env", "")), os.environ.get(c.get("password_env", ""))
            if user and pw:
                smtp.login(user, pw)
            smtp.send_message(msg)


CHANNEL_TYPES = {"console": ConsoleChannel, "file": FileChannel, "webhook": WebhookChannel, "email": EmailChannel}


def build_channels(settings: dict) -> list[Channel]:
    return [CHANNEL_TYPES[name](cfg) for name, cfg in settings["alerts"]["channels"].items()
            if cfg.get("enabled") and name in CHANNEL_TYPES]


# ---- manager --------------------------------------------------------------------
class AlertManager:
    def __init__(self, settings: dict, channels: list[Channel] | None = None, state_path: str | Path | None = None):
        self.cfg = settings["alerts"]
        self.channels = build_channels(settings) if channels is None else channels
        self.min_rank = SEV_RANK[self.cfg["min_severity"]]
        self.state_path = Path(state_path) if state_path else None
        self.state: dict = {}
        if self.state_path and self.state_path.exists():
            self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.errors: list[tuple[str, str]] = []
        self.suppressed = 0

    def process(self, findings: list[Finding]) -> list[Alert]:
        sent = []
        for f in findings:
            rank = SEV_RANK[f.severity]
            if rank < self.min_rank:
                continue
            key = f"{f.device}|{f.kind}|{f.peer}|{f.port}"
            prev = self.state.get(key)
            if prev and f.first_seen - prev["t"] < self.cfg["dedupe_seconds"] and rank <= prev["rank"]:
                self.suppressed += 1
                continue
            alert = build_alert(f)
            for ch in self.channels:
                if rank < ch.min_rank:
                    continue
                try:
                    ch.send(alert)
                    alert.channels.append(ch.name)
                except Exception as exc:        # one broken channel must not block the others
                    self.errors.append((ch.name, f"{type(exc).__name__}: {exc}"))
            self.state[key] = {"t": f.last_seen, "rank": rank}
            sent.append(alert)
        if self.state_path:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        return sent
