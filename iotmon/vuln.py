"""Rule-based vulnerability / exposure analysis.

The anomaly detectors answer "is this device behaving differently from normal?".  This module answers a
different, rule-driven question: "does this device show a KNOWN risky pattern, whatever its baseline says?"
Examples: Telnet answering, clear-text protocols, a device scanning the internet like Mirai.

How it works
  1. Summarise each monitored device's traffic into "services": (direction, scope, proto, port) -> flows, replies, peers.
  2. Compare the summary with the rules in config/vuln_rules.yaml.
  3. Every rule that matches becomes a VulnFinding with evidence, a fix, and ATT&CK / NIST / ISO tags.

Honest limit: passive flow data shows exposure and behaviour. It cannot confirm a default password or an unpatched
firmware version, so findings are indicators to verify.
"""
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .baseline import device_flows
from .mitre import TECHNIQUES
from .net import scope

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "config" / "vuln_rules.yaml"
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class VulnFinding:
    rule_id: str
    title: str
    category: str
    severity: str
    device: str
    device_ip: str
    device_type: str
    description: str
    recommendation: str
    evidence: dict
    attack: list = field(default_factory=list)      # technique ids
    nist: list = field(default_factory=list)
    iso: list = field(default_factory=list)

    def techniques(self) -> list[dict]:
        out = []
        for t in self.attack:
            if t in TECHNIQUES:
                name, tactic = TECHNIQUES[t]
                out.append({"id": t, "name": name, "tactic": tactic, "why": self.title})
        return out

    def as_dict(self) -> dict:
        return {"rule_id": self.rule_id, "title": self.title, "category": self.category, "severity": self.severity,
                "device": self.device, "device_ip": self.device_ip, "evidence": self.evidence,
                "recommendation": self.recommendation, "attack": self.attack, "nist": self.nist, "iso": self.iso}


def load_rules(path=None) -> list[dict]:
    raw = yaml.safe_load(Path(path or DEFAULT_RULES).read_text(encoding="utf-8")) or {}
    rules = raw.get("rules", [])
    for r in rules:
        for k in ("id", "title", "severity", "direction"):
            if k not in r:
                raise ValueError(f"rule {r.get('id', '?')} is missing '{k}'")
        if r["severity"] not in SEV_RANK:
            raise ValueError(f"rule {r['id']}: unknown severity {r['severity']}")
    return rules


def _port_set(spec) -> set[int] | None:
    """[23, '6660-6669'] -> {23, 6660, ..., 6669}; None means any port."""
    if not spec:
        return None
    out: set[int] = set()
    for item in spec:
        if isinstance(item, str) and "-" in item:
            lo, hi = item.split("-", 1)
            out.update(range(int(lo), int(hi) + 1))
        else:
            out.add(int(item))
    return out


def _profile(flows, inventory) -> dict[str, dict]:
    """device name -> {(direction, scope, proto, port): {flows, answered, peers, first, last}}"""
    prof: dict[str, dict] = defaultdict(dict)
    for v in device_flows(flows, inventory):
        if v.device.role != "iot":
            continue
        key = (v.direction, scope(v.peer_ip), v.proto, v.port)
        e = prof[v.device.name].get(key)
        if e is None:
            e = prof[v.device.name][key] = {"flows": 0, "answered": 0, "peers": set(), "first": v.start, "last": v.start}
        e["flows"] += 1
        e["answered"] += int(v.answered)
        if len(e["peers"]) < 5000:
            e["peers"].add(v.peer_ip)
        e["first"], e["last"] = min(e["first"], v.start), max(e["last"], v.start)
    return prof


def analyse(flows, inventory, rules=None) -> list[VulnFinding]:
    """Run every rule over every monitored device. Returns findings, worst first."""
    rules = rules if rules is not None else load_rules()
    prof = _profile(flows, inventory)
    by_name = {d.name: d for d in inventory.values()}
    out: list[VulnFinding] = []
    for name, services in prof.items():
        dev = by_name[name]
        for r in rules:
            ports = _port_set(r.get("ports"))
            want_dir, want_scope, want_proto = r["direction"], r.get("scope", "any"), r.get("proto", "any")
            want_ans = r.get("answered", "any")
            flows_n, peers, matched_ports, first, last, answered_n = 0, set(), set(), None, None, 0
            for (direction, sc, proto, port), e in services.items():
                if want_dir != "any" and direction != want_dir:
                    continue
                if want_scope != "any" and sc != want_scope:
                    continue
                if want_proto != "any" and proto != want_proto:
                    continue
                if ports is not None and port not in ports:
                    continue
                if want_ans is False and e["flows"] - e["answered"] < r.get("min_unanswered_ratio", 0.0) * e["flows"]:
                    continue      # judged PER SERVICE: a real scan is mostly unanswered on that port; a busy cloud client is not
                if want_ans is True:
                    n = e["answered"]
                elif want_ans is False:
                    n = e["flows"] - e["answered"]
                else:
                    n = e["flows"]
                if n <= 0:
                    continue
                flows_n += n
                answered_n += e["answered"]
                peers |= e["peers"]
                matched_ports.add(port)
                first = e["first"] if first is None else min(first, e["first"])
                last = e["last"] if last is None else max(last, e["last"])
            if flows_n < r.get("min_flows", 1) or len(peers) < r.get("min_peers", 1):
                continue
            out.append(VulnFinding(
                rule_id=r["id"], title=r["title"], category=r.get("category", "Exposure"), severity=r["severity"],
                device=name, device_ip=dev.ip, device_type=dev.type, description=" ".join(str(r.get("description", "")).split()),
                recommendation=r.get("recommendation", ""),
                evidence={"matching_flows": flows_n, "distinct_peers": len(peers), "ports": sorted(matched_ports)[:12],
                          "example_peers": sorted(peers)[:5], "first_seen": first, "last_seen": last},
                attack=list(r.get("attack", [])), nist=list(r.get("nist", [])), iso=[str(x) for x in r.get("iso", [])]))
    out.sort(key=lambda v: (-SEV_RANK[v.severity], v.device, v.rule_id))
    return out
