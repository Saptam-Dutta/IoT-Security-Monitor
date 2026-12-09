"""Map each finding to MITRE ATT&CK techniques, the common language SOC teams use.

Why: "RHYTHM_ANOMALY" means nothing to a stranger; "T1071 Application Layer Protocol (Command and Control)"
means the same thing to every security team in the world, and lets an analyst look up what to do next.

Honest caveats (say these in the viva):
  * ATT&CK Enterprise is the standard public catalogue but is not IoT-specific; the tag is the most plausible
    technique for the observed behavior, NOT proof that the attacker used it.
  * We only see network metadata, so several techniques could fit; each mapping carries a short "why".
Technique details: https://attack.mitre.org/techniques/<ID>/
"""

TECHNIQUES = {
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1102": ("Web Service", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1200": ("Hardware Additions", "Initial Access"),
}

# Order of tactics along an attack, used by the dashboard strip.
TACTIC_ORDER = ["Initial Access", "Credential Access", "Discovery", "Lateral Movement",
                "Command and Control", "Exfiltration", "Impact"]

REMOTE_LOGIN_PORTS = {22, 23, 2323}


def _t(tid: str, why: str) -> dict:
    name, tactic = TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic": tactic, "why": why, "url": f"https://attack.mitre.org/techniques/{tid}/"}


def techniques_for(f) -> list[dict]:
    """ATT&CK techniques that best describe a Finding (see detect.Finding)."""
    k, external = f.kind, f.peer_scope == "external"
    if k == "BEACONING":
        return [_t("T1071", "regular call-backs to a server the device never used before")]
    if k == "RHYTHM_ANOMALY":
        return [_t("T1071", "a known server is being polled far more often than normal"),
                _t("T1102", "malware may be relaying through a legitimate, already-allowed web service")]
    if k == "OUTBOUND_SCAN":
        return [_t("T1046", "the device is probing many internet hosts, as a worm does when looking for more victims")]
    if k == "NEW_DESTINATION":
        return [_t("T1071", "first contact with a never-seen external server (possible C2)")] if external \
            else [_t("T1021", "device started talking to an internal host it never used")]
    if k == "NEW_PORT":
        return [_t("T1571", "a new service port on a host the device already talks to")]
    if k == "UNAUTHORIZED_ATTEMPTS":
        scan = len(f.evidence.get("targets", [])) >= 3
        return [_t("T1046", "unanswered probes at several internal services")] if scan \
            else [_t("T1021", "attempted connection to an internal service it never uses")]
    if k == "UNEXPECTED_INBOUND":
        if not external:
            return [_t("T1046", "another internal device is probing this device's services (seen from the victim's side)")]
        if f.port in REMOTE_LOGIN_PORTS:
            return [_t("T1110", f"repeated connection attempts to remote-login port {f.port} (Telnet/SSH guessing)")]
        return [_t("T1190", "an outside host is trying to reach a service on the device")]
    if k == "VOLUME_ANOMALY":
        if f.evidence.get("metric") == "flows":
            return [_t("T1498", "a burst of connections, as seen when a device joins a DDoS botnet")]
        return [_t("T1041", "far more data than normal leaving the device, often to a new server")]
    if k == "UNMANAGED_DEVICE":
        return [_t("T1200", "an unregistered device appeared on the IoT network")]
    return []


def primary_tactic(f) -> str:
    t = techniques_for(f)
    return t[0]["tactic"] if t else "Unmapped"
