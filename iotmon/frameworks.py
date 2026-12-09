"""NIST and ISO controls, tied to what the monitor actually does.

MITRE ATT&CK (mitre.py) answers "what is the attacker doing?".  This file answers two more questions a
security manager asks:
    * NIST CSF 2.0 / NIST IR 8259A : which security outcome does this finding relate to?
    * ISO/IEC 27001:2022 Annex A   : which control would an auditor expect to see for it?

Three honest points (say them in the viva):
  1. The mapping is a JUDGEMENT.  A finding "relates to" a control; it does not make an organisation compliant.
  2. A passive network monitor supports only some controls (detect, identify, contain).  `TOOL_CONTROLS` says,
     for each control, what the tool does and whether that is Implemented, Partial or Not covered.
  3. Titles below were written from the 2024 NIST CSF 2.0 and the 2022 edition of ISO/IEC 27001 Annex A.
     Check wording against your copy of the standard before quoting it.
"""

# id -> (framework, title, group)
CATALOG = {
    # ---- NIST Cybersecurity Framework 2.0 -------------------------------------------------------------
    "ID.AM-01": ("NIST CSF 2.0", "Inventories of hardware managed by the organization are maintained", "Identify"),
    "ID.AM-03": ("NIST CSF 2.0", "Representations of authorized network communication and data flows are maintained", "Identify"),
    "ID.RA-01": ("NIST CSF 2.0", "Vulnerabilities in assets are identified, validated, and recorded", "Identify"),
    "PR.AA-01": ("NIST CSF 2.0", "Identities and credentials for authorized users, services, and hardware are managed", "Protect"),
    "PR.DS-02": ("NIST CSF 2.0", "The confidentiality, integrity, and availability of data-in-transit are protected", "Protect"),
    "PR.IR-01": ("NIST CSF 2.0", "Networks and environments are protected from unauthorized logical access and usage", "Protect"),
    "PR.PS-01": ("NIST CSF 2.0", "Configuration management practices are established and applied", "Protect"),
    "DE.CM-01": ("NIST CSF 2.0", "Networks and network services are monitored to find potentially adverse events", "Detect"),
    "DE.AE-02": ("NIST CSF 2.0", "Potentially adverse events are analyzed to better understand associated activities", "Detect"),
    "DE.AE-03": ("NIST CSF 2.0", "Information is correlated from multiple sources", "Detect"),
    "DE.AE-06": ("NIST CSF 2.0", "Information on adverse events is provided to authorized staff and tools", "Detect"),
    "RS.AN-03": ("NIST CSF 2.0", "Analysis is performed to establish what has taken place during an incident and its root cause", "Respond"),
    "RS.MA-02": ("NIST CSF 2.0", "Incident reports are triaged and validated", "Respond"),
    "RS.MI-01": ("NIST CSF 2.0", "Incidents are contained", "Respond"),
    # ---- NIST IR 8259A: IoT device cybersecurity capability core baseline ------------------------------
    "8259A.ID": ("NIST IR 8259A", "Device identification: the device can be uniquely identified", "IoT baseline"),
    "8259A.CFG": ("NIST IR 8259A", "Device configuration: configuration can be changed and protected", "IoT baseline"),
    "8259A.DP": ("NIST IR 8259A", "Data protection: data stored and sent is protected", "IoT baseline"),
    "8259A.LA": ("NIST IR 8259A", "Logical access to interfaces: access to local and network interfaces is limited", "IoT baseline"),
    "8259A.CSA": ("NIST IR 8259A", "Cybersecurity state awareness: the device's security state can be observed", "IoT baseline"),
    # ---- ISO/IEC 27001:2022 Annex A -------------------------------------------------------------------
    "5.9": ("ISO 27001:2022", "Inventory of information and other associated assets", "Organizational"),
    "5.24": ("ISO 27001:2022", "Information security incident management planning and preparation", "Organizational"),
    "5.25": ("ISO 27001:2022", "Assessment and decision on information security events", "Organizational"),
    "5.26": ("ISO 27001:2022", "Response to information security incidents", "Organizational"),
    "8.5": ("ISO 27001:2022", "Secure authentication", "Technological"),
    "8.8": ("ISO 27001:2022", "Management of technical vulnerabilities", "Technological"),
    "8.9": ("ISO 27001:2022", "Configuration management", "Technological"),
    "8.15": ("ISO 27001:2022", "Logging", "Technological"),
    "8.16": ("ISO 27001:2022", "Monitoring activities", "Technological"),
    "8.20": ("ISO 27001:2022", "Networks security", "Technological"),
    "8.21": ("ISO 27001:2022", "Security of network services", "Technological"),
    "8.22": ("ISO 27001:2022", "Segregation of networks", "Technological"),
    "8.24": ("ISO 27001:2022", "Use of cryptography", "Technological"),
}

# Which controls each kind of finding relates to.
FINDING_CONTROLS = {
    "BEACONING": ["DE.CM-01", "DE.AE-02", "8.16", "5.25", "8259A.CSA"],
    "RHYTHM_ANOMALY": ["DE.CM-01", "DE.AE-02", "8.16", "5.25", "8259A.CSA"],
    "OUTBOUND_SCAN": ["DE.CM-01", "DE.AE-02", "RS.MI-01", "8.16", "8.20", "5.26"],
    "NEW_DESTINATION": ["DE.CM-01", "ID.AM-03", "8.16", "8.20", "8259A.CSA"],
    "NEW_PORT": ["DE.CM-01", "ID.AM-03", "8.16", "8.20"],
    "UNAUTHORIZED_ATTEMPTS": ["DE.CM-01", "PR.IR-01", "8.16", "8.22"],
    "UNEXPECTED_INBOUND": ["PR.IR-01", "DE.CM-01", "8.20", "8.22", "8259A.LA"],
    "VOLUME_ANOMALY": ["DE.CM-01", "DE.AE-02", "8.16"],
    "UNMANAGED_DEVICE": ["ID.AM-01", "5.9", "8259A.ID", "DE.CM-01"],
}

# What this tool does about each control (the "coverage" view). status: Implemented | Partial | Not covered
TOOL_CONTROLS = {
    "ID.AM-01": ("Implemented", "inventory.py discovers every device passively and flags unregistered ones"),
    "ID.AM-03": ("Implemented", "baseline.py learns the allowed destinations, ports and rhythm per device type"),
    "ID.RA-01": ("Partial", "vuln.py records exposure indicators from traffic; it cannot scan firmware or confirm passwords"),
    "PR.AA-01": ("Partial", "vuln.py flags services that invite default-credential attacks; credentials themselves are not checked"),
    "PR.DS-02": ("Partial", "vuln.py flags clear-text protocols (HTTP, FTP, MQTT); payloads are not inspected"),
    "PR.IR-01": ("Partial", "detects unexpected inbound and unauthorized connections; enforcement is left to the firewall"),
    "PR.PS-01": ("Partial", "flags risky configuration seen on the wire (for example UPnP)"),
    "DE.CM-01": ("Implemented", "capture/zeek reader, flows, detectors watch network traffic continuously"),
    "DE.AE-02": ("Implemented", "detect.py merges deviations into findings; risk.py scores them 0-100"),
    "DE.AE-03": ("Implemented", "risk.py adds a correlation bonus when independent signals agree"),
    "DE.AE-06": ("Implemented", "alerts.py sends to console, file, webhook and email with de-duplication"),
    "RS.AN-03": ("Partial", "findings carry evidence and ATT&CK technique; root cause still needs a human"),
    "RS.MA-02": ("Partial", "severity and risk band help triage; the dashboard lets an analyst acknowledge findings"),
    "RS.MI-01": ("Implemented", "isolate.py writes quarantine scripts for score-100 devices (a person runs them)"),
    "8259A.ID": ("Implemented", "device identity by MAC/IP in the asset register"),
    "8259A.CFG": ("Not covered", "the monitor cannot change device configuration"),
    "8259A.DP": ("Partial", "only clear-text use is detected, not stored data"),
    "8259A.LA": ("Partial", "inbound access to device interfaces is observed and flagged"),
    "8259A.CSA": ("Implemented", "per-device behaviour baseline gives the security state awareness the device lacks"),
    "5.9": ("Implemented", "asset register plus passive discovery"),
    "5.24": ("Partial", "alert rules and quarantine playbook; the written plan is an organisational task"),
    "5.25": ("Implemented", "severity, risk band and ATT&CK mapping support the decision on an event"),
    "5.26": ("Implemented", "auto-quarantine script generation and release workflow"),
    "8.5": ("Partial", "flags remote-login services; authentication strength is not verified"),
    "8.8": ("Partial", "rule-based exposure analysis; no CVE or patch scanning"),
    "8.9": ("Partial", "flags risky configuration visible on the network"),
    "8.15": ("Implemented", "alerts.jsonl and the findings list are the log of security events"),
    "8.16": ("Implemented", "continuous behavioural monitoring of every IoT device"),
    "8.20": ("Partial", "detects unexpected traffic; the network controls themselves belong to the gateway"),
    "8.21": ("Partial", "flags insecure network services (clear-text protocols)"),
    "8.22": ("Partial", "detects flows that cross segments unexpectedly; segmentation is a network design task"),
    "8.24": ("Partial", "flags use of clear-text where encryption is expected"),
}


def control(cid: str) -> dict:
    fw, title, group = CATALOG[cid]
    return {"id": cid, "framework": fw, "title": title, "group": group}


def controls_for_finding(f) -> list[dict]:
    """NIST / ISO controls related to a detect.Finding."""
    return [control(c) for c in FINDING_CONTROLS.get(f.kind, [])]


def controls_for_ids(ids) -> list[dict]:
    return [control(c) for c in ids if c in CATALOG]


def coverage(findings, vulns) -> list[dict]:
    """One row per control: what the tool does, and how many findings / vulnerabilities in THIS capture relate to it."""
    hits: dict[str, set] = {c: set() for c in CATALOG}
    vhits: dict[str, set] = {c: set() for c in CATALOG}
    for f in findings:
        for c in FINDING_CONTROLS.get(f.kind, []):
            hits[c].add(f.id)
    for v in vulns:
        for c in v.nist + v.iso:
            if c in vhits:
                vhits[c].add(f"{v.device}|{v.rule_id}")
    rows = []
    for cid, (fw, title, group) in CATALOG.items():
        status, how = TOOL_CONTROLS.get(cid, ("Not covered", "-"))
        rows.append({"id": cid, "framework": fw, "group": group, "title": title, "status": status, "how": how,
                     "findings": len(hits[cid]), "vulns": len(vhits[cid])})
    return rows
