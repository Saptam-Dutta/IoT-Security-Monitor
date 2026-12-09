"""Central SOC-style monitoring dashboard: ONE self-contained HTML file (no server, no internet, no extra packages).

Open data/dashboard.html in any browser. Pages (sidebar):
  Overview | Device Inventory | Threat Detection | Findings | Alerts | Quarantined Devices

How it fits together
  * This module (Python) turns the detection result into HTML tables with every value HTML-escaped.
  * iotmon/assets/dashboard.css  - the design system (colours, layout, components)
  * iotmon/assets/dashboard.js   - navigation, search / filters / sorting, expandable rows, charts
  Both asset files are read and INLINED into the page at generation time, so the output stays one
  file that works when double-clicked (file://) and the existing commands still produce it.
  Chart data comes from result.series (the same per-window numbers the detectors use) and is
  embedded as JSON; nothing is invented in the browser.
In watch mode the page refreshes itself every few seconds (meta refresh keeps the current page).
"""
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .detect import DetectionResult, fmt_bytes, fmt_time
from .frameworks import controls_for_finding, controls_for_ids, coverage
from .mitre import TACTIC_ORDER, primary_tactic, techniques_for
from .volume import threshold

def esc(v, quote: bool = True) -> str:
    """HTML-escape any value (numbers included)."""
    return html.escape(str(v), quote=quote)


ASSETS = Path(__file__).parent / "assets"

BAND_COLOR = {"low": "#3fb77c", "medium": "#e3b341", "high": "#f0883e", "critical": "#f2545b"}
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SIGNALS = [("new_destination", "New destination"), ("beaconing", "Beaconing"),
           ("volume", "Volume anomaly"), ("unauthorized", "Unauthorized")]

_ICONS = {
    "logo": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "overview": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    "inventory": '<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01"/>',
    "threats": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "findings": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    "alerts": '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
    "quarantine": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "vulns": '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
    "frameworks": '<path d="M4 4h16v16H4z"/><path d="M4 10h16M10 4v16"/>',
    "monitor": '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.5-4.5"/>',
    "shield": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M12 8v5M12 16.5h.01"/>',
    "gauge": '<path d="M4 18a9 9 0 1 1 16 0"/><path d="M12 14l4-5"/>',
    "chev": '<path d="M9 18l6-6-6-6"/>',
    "refresh": '<path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 3v6h-6"/>',
    "menu": '<path d="M3 6h18M3 12h18M3 18h18"/>',
}


def _icon(name: str) -> str:
    return (f'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{_ICONS[name]}</svg>')


def _pill(level: str) -> str:
    return f'<span class="pill {esc(level)}">{esc(level)}</span>'


def _json(obj) -> str:
    """JSON that is safe to place inside a <script> element."""
    return json.dumps(obj).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _search_blob(*parts) -> str:
    return esc(" ".join(str(p) for p in parts if p).lower(), quote=True)


def _score_cell(score: int, band: str) -> str:
    return (f'<div class="score"><span class="meter"><i style="width:{int(score)}%;background:{BAND_COLOR[band]}"></i></span>'
            f'<b>{int(score)}</b></div>')


def _kv(items: list[tuple[str, str]]) -> str:
    return "<dl class=\"kv\">" + "".join(f"<dt>{esc(k)}</dt><dd>{v}</dd>" for k, v in items) + "</dl>"


def _short(v, n=160) -> str:
    s = str(v)
    return esc(s if len(s) <= n else s[: n - 1] + "…")


def _tech_badges(techs) -> str:
    return "".join(f'<span class="tech" title="{esc(t["tactic"])}: {esc(t["name"])}">{esc(t["id"])}</span>' for t in techs) or '<span class="dim">-</span>'


def _tech_detail(techs) -> str:
    if not techs:
        return '<p class="dim">No ATT&amp;CK technique mapped.</p>'
    return "<ul>" + "".join(f'<li><b>{esc(t["id"])} {esc(t["name"])}</b> <span class="dim">({esc(t["tactic"])})</span><br>'
                            f'<span class="dim">{esc(t["why"])}</span></li>' for t in techs) + "</ul>"


def _tbl_head(cols) -> str:
    """cols: (label, sort-kind or None, extra-class). First column is always the expand chevron."""
    ths = ['<th class="chev" aria-label="Expand"></th>']
    for label, sort, cls in cols:
        attrs = (f' data-sort="{sort}"' if sort else "") + (f' class="{cls}"' if cls else "")
        ths.append(f"<th{attrs}>{esc(label)}</th>")
    return "<thead><tr>" + "".join(ths) + "</tr></thead>"


def _td(label, content, v=None, cls="") -> str:
    attrs = f' data-label="{esc(label)}"' + (f' data-v="{esc(str(v), quote=True)}"' if v is not None else "") + (f' class="{cls}"' if cls else "")
    return f"<td{attrs}>{content}</td>"


def _row(tb_attrs: str, cells: list[str], detail: str, ncols: int, q: bool = False) -> str:
    chev = f'<td class="chev">{_icon("chev")}</td>'
    return (f'<tbody class="rec{" q-row" if q else ""}" {tb_attrs}><tr class="main" tabindex="0" aria-expanded="false">{chev}{"".join(cells)}</tr>'
            f'<tr class="detail"><td colspan="{ncols + 1}"><div class="detail">{detail}</div></td></tr></tbody>')


def _toolbar(placeholder: str, selects: list[tuple[str, str, list[str]]]) -> str:
    out = [f'<input type="search" data-search placeholder="{esc(placeholder)}" aria-label="{esc(placeholder)}">']
    for field, label, options in selects:
        opts = "".join(f'<option value="{esc(o, quote=True)}">{esc(o)}</option>' for o in options)
        out.append(f'<select data-field="{field}" aria-label="{esc(label)}"><option value="">{esc(label)}</option>{opts}</select>')
    out.append('<span class="count-label"></span>')
    return f'<div class="toolbar">{"".join(out)}</div>'


def _table(toolbar: str, head: str, bodies: list[str], empty_msg: str, box_id: str = "") -> str:
    idattr = f' id="{box_id}"' if box_id else ""
    if not bodies:
        return f'<div class="tbl"{idattr}><p class="empty">{esc(empty_msg)}</p></div>'
    return (f'<div class="tbl"{idattr}>{toolbar}<div class="tbl-scroll"><table class="rt">{head}{"".join(bodies)}</table></div>'
            f'<p class="empty empty-filter" style="display:none">No rows match the current search or filters.</p></div>')


def _kpi(icon, label, value, sub, color, goto: str = "") -> str:
    go = f' data-goto="{goto}" tabindex="0" role="link"' if goto else ""
    return (f'<div class="kpi"{go} style="--k:{color}"><div class="kpi-top"><span class="kpi-label">{esc(label)}</span>'
            f'<span class="kpi-icon">{_icon(icon)}</span></div><div class="kpi-value">{value}</div><div class="kpi-sub">{sub}</div></div>')



def _chips(ctrls) -> str:
    return "".join(f'<span class="tag" title="{esc(c["framework"] + ": " + c["title"], quote=True)}">{esc(c["framework"].split()[0])} {esc(c["id"])}</span>' for c in ctrls) \
        or '<span class="dim">-</span>'


def _ctrl_list(ctrls) -> str:
    if not ctrls:
        return '<p class="dim">No control mapped.</p>'
    return "<ul>" + "".join(f'<li><b>{esc(c["framework"])} {esc(c["id"])}</b> <span class="dim">{esc(c["title"])}</span></li>' for c in ctrls) + "</ul>"


def _vuln_section(vulns, bands) -> str:
    rows = []
    for v in vulns:
        techs, ctrls = v.techniques(), controls_for_ids(v.nist + v.iso)
        e = v.evidence
        ev = [("Matching connections", esc(e.get("matching_flows", 0))), ("Distinct hosts", esc(e.get("distinct_peers", 0))),
              ("Ports", esc(", ".join(map(str, e.get("ports", []))) or "-")),
              ("Example hosts", esc(", ".join(e.get("example_peers", [])) or "-"))]
        if e.get("first_seen"):
            ev += [("First seen (UTC)", esc(fmt_time(e["first_seen"]))), ("Last seen (UTC)", esc(fmt_time(e["last_seen"])))]
        det = (f'<div class="detail-grid"><div><h4>What it means</h4><p>{esc(v.description)}</p><h4>What to do</h4><p>{esc(v.recommendation)}</p></div>'
               f'<div><h4>Evidence</h4>{_kv(ev)}</div><div><h4>MITRE ATT&amp;CK</h4>{_tech_detail(techs)}</div>'
               f'<div><h4>NIST / ISO controls</h4>{_ctrl_list(ctrls)}</div></div>')
        short = f'{e.get("matching_flows", 0)} connections, {e.get("distinct_peers", 0)} hosts'
        cells = [_td("Severity", _pill(v.severity), SEV_ORDER[v.severity]),
                 _td("Device", f'<div class="dev"><b>{esc(v.device)}</b><span class="mono">{esc(v.device_ip)}</span></div>', v.device),
                 _td("Rule", f'<b>{esc(v.rule_id)}</b> {esc(v.title)}', v.rule_id),
                 _td("Category", esc(v.category), v.category),
                 _td("Evidence", esc(short)),
                 _td("Frameworks", _chips(ctrls[:4]) + _tech_badges(techs))]
        attrs = (f'data-sev="{v.severity}" data-device="{esc(v.device, quote=True)}" data-cat="{esc(v.category, quote=True)}" '
                 f'data-search="{_search_blob(v.device, v.device_ip, v.rule_id, v.title, v.category, v.description)}"')
        rows.append(_row(attrs, cells, det, 6))
    head = _tbl_head([("Severity", "num", ""), ("Device", "text", ""), ("Rule", "text", ""), ("Category", "text", ""), ("Evidence", None, ""), ("Frameworks", None, "")])
    cats = sorted({v.category for v in vulns})
    devs = sorted({v.device for v in vulns})
    return _table(_toolbar("Search rules, devices…", [("sev", "All severities", bands), ("device", "All devices", devs), ("cat", "All categories", cats)]),
                  head, rows, "No rule matched: none of the configured risky patterns was seen in this traffic.")


def _framework_section(findings, vulns) -> str:
    rows_data = coverage(findings, vulns)
    summary = {}
    for r in rows_data:
        s = summary.setdefault(r["framework"], {"Implemented": 0, "Partial": 0, "Not covered": 0, "evidence": 0})
        s[r["status"]] += 1
        s["evidence"] += int(bool(r["findings"] or r["vulns"]))
    cards = "".join(
        f'<div class="fwcard"><b>{esc(fw)}</b><span class="big">{s["Implemented"] + s["Partial"]}<small> / {sum(s[k] for k in ("Implemented", "Partial", "Not covered"))} supported</small></span>'
        f'<span class="dim">{s["Implemented"]} implemented, {s["Partial"]} partial, {s["Not covered"]} not covered</span>'
        f'<span class="dim">{s["evidence"]} with evidence in this capture</span></div>' for fw, s in summary.items())
    body = []
    for r in rows_data:
        ev = f'{r["findings"]} findings, {r["vulns"]} rule hits' if (r["findings"] or r["vulns"]) else "none in this capture"
        det = f'<div class="detail-grid"><div><h4>How this system supports it</h4><p>{esc(r["how"])}</p></div></div>'
        cells = [_td("Framework", esc(r["framework"]), r["framework"]), _td("Control", f'<b>{esc(r["id"])}</b>', r["id"]),
                 _td("Title", f'<div class="clip">{esc(r["title"])}</div>'),
                 _td("Support", f'<span class="tag st-{esc(r["status"].split()[0].lower())}">{esc(r["status"])}</span>', r["status"]),
                 _td("Evidence here", esc(ev), r["findings"] + r["vulns"])]
        attrs = (f'data-fw="{esc(r["framework"], quote=True)}" data-status="{esc(r["status"], quote=True)}" '
                 f'data-search="{_search_blob(r["framework"], r["id"], r["title"], r["how"], r["status"])}"')
        body.append(_row(attrs, cells, det, 5))
    head = _tbl_head([("Framework", "text", ""), ("Control", "text", ""), ("Title", None, ""), ("Support", "text", ""), ("Evidence here", "num", "")])
    fws = list(summary)
    tbl = _table(_toolbar("Search controls…", [("fw", "All frameworks", fws), ("status", "Any support level", ["Implemented", "Partial", "Not covered"])]),
                 head, body, "No controls.")
    # ATT&CK techniques actually seen (findings + rule hits)
    seen: dict[str, dict] = {}
    for f in findings:
        for t in techniques_for(f):
            seen.setdefault(t["id"], dict(t, findings=0, vulns=0))["findings"] += 1
    for v in vulns:
        for t in v.techniques():
            seen.setdefault(t["id"], dict(t, findings=0, vulns=0))["vulns"] += 1
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    trs = "".join(f'<tr><td>{esc(t["tactic"])}</td><td><b>{esc(t["id"])}</b> {esc(t["name"])}</td>'
                  f'<td class="num">{t["findings"]}</td><td class="num">{t["vulns"]}</td></tr>'
                  for t in sorted(seen.values(), key=lambda t: (order.get(t["tactic"], 99), t["id"])))
    attack = (f'<table class="simple"><thead><tr><th>Tactic</th><th>Technique</th><th class="num">Findings</th><th class="num">Rule hits</th></tr></thead><tbody>{trs}</tbody></table>'
              if trs else '<p class="empty">No ATT&amp;CK techniques observed.</p>')
    return (f'<div class="note">One finding can relate to a MITRE ATT&amp;CK technique, a NIST control and an ISO control at once. '
            f'"Supports" describes what this passive monitor contributes; it does <b>not</b> mean an organisation is compliant. '
            f'Control wording should be checked against the official standards.</div>'
            f'<div class="fwcards">{cards}</div>'
            f'<div class="panel"><div class="panel-head"><h2>NIST CSF 2.0, NIST IR 8259A and ISO/IEC 27001 controls</h2><span class="hint">Click a row to see how the system supports it.</span></div>{tbl}</div>'
            f'<div class="panel"><div class="panel-head"><h2>MITRE ATT&amp;CK techniques seen</h2></div><div class="panel-body">{attack}</div></div>')


def _eval_panel(ev: dict) -> str:
    if not ev or "error" in ev:
        return ""
    pct = lambda v: "n/a" if v is None else f"{v * 100:.1f}%"
    ttd = "-" if ev.get("time_to_detect_s") is None else f'{ev["time_to_detect_s"]:.0f} s'
    left = [("Capture", esc(ev["capture"])), ("Ground truth", esc(ev["truth"])), ("Device", f'{esc(ev["device"])} ({esc(ev["device_ip"])})'),
            ("Baseline", esc(ev["baseline"])), ("Test flows", f'{ev["test_flows"]:,}'), ("Malicious test flows", f'{ev["test_malicious_flows"]:,}')]
    right = [("Flow precision", pct(ev["precision"])), ("Flow recall", pct(ev["recall"])), ("F1", pct(ev["f1"])), ("Time to detect", ttd),
             ("True / false positives", f'{ev["tp"]:,} / {ev["fp"]:,}'), ("Missed (false negatives)", f'{ev["fn"]:,}')]
    labels = ", ".join(f"{esc(k)} ({n})" for k, n in ev.get("detail_labels", {}).items()) or "-"
    return (f'<div class="panel"><div class="panel-head"><h2>Ground-truth evaluation (labelled traffic)</h2><span class="hint">Scored against the dataset labels.</span></div>'
            f'<div class="panel-body"><div class="detail-grid"><div class="detail"><h4>Capture</h4>{_kv(left)}</div><div class="detail"><h4>Result</h4>{_kv(right)}</div>'
            f'<div class="detail"><h4>Malicious labels in the test part</h4><p>{labels}</p></div></div></div></div>')


def render_dashboard(result: DetectionResult, alerts: list, quarantined: dict, baseline=None, settings=None,
                     refresh: int | None = None, title: str = "IoT Security Monitor", vulns=None, extras=None) -> str:
    vulns = vulns or []
    extras = extras or {}
    risks = result.risks
    by_risk = {r.device: r for r in risks}
    findings = result.findings
    serious = [f for f in findings if f.severity in ("high", "critical")]
    top = next((r for r in risks if r.score > 0), None)
    by_id = {f.id: f for f in findings}
    inv = sorted(result.inventory.values(), key=lambda d: (d.role, d.ip))
    dev_by_name = {d.name: d for d in result.inventory.values()}

    # ------------------------------------------------------------------ Overview: KPI cards
    sev_counts = {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")}
    unmanaged = sum(1 for d in result.inventory.values() if not d.managed)
    channels = sorted({c for a in alerts for c in a.channels})
    f_sub = " ".join(f'<span class="pill {s}">{n} {s}</span>' for s, n in sev_counts.items() if n) or "No findings"
    kpis = "".join([
        _kpi("monitor", "Devices monitored", len(risks), f"{len(result.inventory)} on the network, {unmanaged} unregistered" if unmanaged
             else f"{len(result.inventory)} on the network, all registered", "#4c8dff", "inventory"),
        _kpi("search", "Total findings", len(findings), f_sub, "#2cc4d8", "findings"),
        _kpi("shield", "High / critical findings", len(serious),
             "Needs analyst attention" if serious else "None open", "#f2545b" if serious else "#3fb77c", "findings"),
        _kpi("alerts", "Alerts sent", len(alerts), esc(", ".join(channels)) if channels else "No alerts sent", "#e3b341", "alerts"),
        _kpi("quarantine", "Quarantined devices", len(quarantined),
             esc(", ".join(quarantined)) if quarantined else "None quarantined", "#f2545b" if quarantined else "#7f90ab", "quarantine"),
        _kpi("vulns", "Vulnerability rules hit", len(vulns),
             " ".join(f'<span class="pill {s}">{n} {s}</span>' for s in ("critical", "high", "medium", "low")
                      if (n := sum(1 for v in vulns if v.severity == s))) or "No risky pattern matched",
             "#f0883e" if any(v.severity in ("high", "critical") for v in vulns) else "#3fb77c", "vulns"),
        _kpi("gauge", "Highest risk score", f"{top.score}" if top else "0",
             (f'<b>{esc(top.device)}</b> {_pill(top.band)}') if top else "All devices normal",
             BAND_COLOR[top.band] if top else "#3fb77c"),
        _kpi("frameworks", "Framework controls evidenced",
             sum(1 for r in coverage(findings, vulns) if r["findings"] or r["vulns"]),
             "NIST CSF, IR 8259A and ISO 27001", "#7f90ab", "frameworks"),
    ])

    # ------------------------------------------------------------------ ATT&CK strip (real findings only)
    by_tactic = {t: [] for t in TACTIC_ORDER}
    for f in findings:
        for t in techniques_for(f):
            by_tactic[t["tactic"]].append((f, t))
    cells = []
    for tactic in TACTIC_ORDER:
        hits = by_tactic[tactic]
        ids = sorted({t["id"] + " " + t["name"] for _, t in hits})
        devs = sorted({f.device for f, _ in hits})
        body = ("<ul>" + "".join(f"<li>{esc(i)}</li>" for i in ids) + "</ul>" f'<span class="dim">{esc(", ".join(devs))}</span>') if hits else '<span class="dim">No findings</span>'
        cells.append(f'<div class="tactic{" hit" if hits else ""}" data-goto-tactic="{esc(tactic, quote=True)}"><span class="tactic-n">{len(hits)}</span><b>{esc(tactic)}</b>{body}</div>')
    attack_html = (f'<div class="panel"><div class="panel-head"><h2>MITRE ATT&amp;CK coverage</h2><span class="hint">Tactics observed in this capture, mapped from the findings '
                   f'(a plausible match, not proof).</span></div><div class="panel-body"><div class="attack">{"".join(cells)}</div></div></div>')

    # ------------------------------------------------------------------ Device risk ranking
    bands = ["critical", "high", "medium", "low"]
    r_rows = []
    for r in risks:
        q = r.device in quarantined
        flag = ' <span class="pill q">quarantined</span>' if q else ""
        reason = esc(r.reasons[0]) if r.reasons else '<span class="dim">Normal behavior</span>'
        sigs = "".join(f'<div class="sig"><span>{esc(lbl)}</span><span class="meter"><i style="width:{int(r.signals.get(k, 0) * 100)}%"></i></span>'
                       f'<span>{r.signals.get(k, 0):.2f}</span></div>' for k, lbl in SIGNALS)
        related = [by_id[i] for i in r.finding_ids if i in by_id]
        rel = ("<ul>" + "".join(f'<li>{_pill(f.severity)} {esc(f.kind.replace("_", " ").title())} &middot; <code>{esc(f.destination())}</code></li>'
                                for f in related) + "</ul>") if related else '<p class="dim">No findings for this device.</p>'
        why = ("<ul>" + "".join(f"<li>{esc(x)}</li>" for x in r.reasons) + "</ul>") if r.reasons else '<p class="dim">Traffic matches the baseline.</p>'
        det = (f'<div class="detail-grid"><div><h4>Why this score</h4>{why}</div><div><h4>Signal strength (0 to 1)</h4>{sigs}</div>'
               f'<div><h4>Related findings</h4>{rel}'
               + (f'<p><button class="linkbtn" data-goto-findings="{esc(r.device, quote=True)}">Open in Findings &rarr;</button></p>' if related else "")
               + f'</div><div><h4>Device</h4>{_kv([("MAC", f"<code>{esc(r.mac)}</code>"), ("Role", esc(r.role)), ("Registered", "yes" if r.managed else "NO"), ("Quarantine", "Quarantined" if q else "Not quarantined")])}</div></div>')
        cells = [
            _td("Device", f'<div class="dev"><b>{esc(r.device)}</b></div>{flag}', r.device),
            _td("IP", f'<span class="mono">{esc(r.ip)}</span>', r.ip),
            _td("Type", esc(r.type), r.type),
            _td("Risk score", _score_cell(r.score, r.band), r.score),
            _td("Band", _pill(r.band), SEV_ORDER[r.band]),
            _td("Top reason", f'<div class="clip">{reason}</div>', cls=""),
        ]
        attrs = (f'data-band="{r.band}" data-quarantine="{"Quarantined" if q else "Not quarantined"}" '
                 f'data-search="{_search_blob(r.device, r.ip, r.type, r.band, r.mac, " ".join(r.reasons))}"')
        r_rows.append(_row(attrs, cells, det, 6, q))
    risk_head = _tbl_head([("Device", "text", ""), ("IP", "text", ""), ("Type", "text", ""), ("Risk score", "num", ""),
                           ("Band", "num", ""), ("Top reason", None, "")])
    risk_tbl = _table(_toolbar("Search devices, IPs, reasons…", [("band", "All bands", bands), ("quarantine", "Any quarantine status", ["Quarantined", "Not quarantined"])]),
                      risk_head, r_rows, "No monitored devices in this capture.")

    # ------------------------------------------------------------------ Findings
    kinds = sorted({f.kind.replace("_", " ").title() for f in findings})
    f_devices = sorted({f.device for f in findings})
    f_rows = []
    for f in findings:
        kind = f.kind.replace("_", " ").title()
        ev = [(k, _short(v)) for k, v in (f.evidence or {}).items()]
        sg = [(k.replace("_", " ").title(), esc(f"{v:.2f}" if isinstance(v, float) else v)) for k, v in (f.signals or {}).items()]
        meta = [("Finding ID", f"<code>{esc(f.id)}</code>"), ("Device type", esc(f.device_type)),
                ("Peer scope", esc(f.peer_scope or "-")), ("First seen (UTC)", esc(fmt_time(f.first_seen))),
                ("Last seen (UTC)", esc(fmt_time(f.last_seen))), ("Detected at (UTC)", esc(fmt_time(f.detected_at))),
                ("Connections", esc(f.count))]
        techs = techniques_for(f)
        det = (f'<div class="detail-grid"><div><h4>What happened</h4><p>{esc(f.summary)}</p><p><button class="btn sm ack" data-ack="{esc(f.id, quote=True)}">Mark as reviewed</button></p></div><div><h4>MITRE ATT&amp;CK</h4>{_tech_detail(techs)}</div>'
               f'<div><h4>NIST / ISO controls</h4>{_ctrl_list(controls_for_finding(f))}</div><div><h4>Details</h4>{_kv(meta)}</div>'
               + (f'<div><h4>Detection signals</h4>{_kv(sg)}</div>' if sg else "")
               + (f'<div><h4>Evidence</h4>{_kv(ev)}</div>' if ev else "") + "</div>")
        cells = [
            _td("Severity", _pill(f.severity), SEV_ORDER[f.severity]),
            _td("First seen (UTC)", esc(fmt_time(f.first_seen)), f.first_seen, "mono"),
            _td("Device", f'<div class="dev"><b>{esc(f.device)}</b><span class="mono">{esc(f.device_ip)}</span></div>', f.device),
            _td("Kind", esc(kind), kind),
            _td("Destination", f'<code>{esc(f.destination())}</code>', f.destination()),
            _td("ATT&CK", _tech_badges(techs), "".join(t["id"] for t in techs)),
            _td("What happened", f'<div class="clip">{esc(f.summary)}</div>'),
        ]
        attrs = (f'data-id="{esc(f.id, quote=True)}" data-first="{f.first_seen:.0f}" data-sev="{f.severity}" data-device="{esc(f.device, quote=True)}" data-kind="{esc(kind, quote=True)}" data-tactic="{esc(primary_tactic(f), quote=True)}" '
                 f'data-search="{_search_blob(f.device, f.device_ip, kind, f.destination(), f.summary, f.severity, " ".join(t["id"] + " " + t["name"] for t in techs))}"')
        f_rows.append(_row(attrs, cells, det, 7, f.device in quarantined))
    f_head = _tbl_head([("Severity", "num", ""), ("First seen (UTC)", "num", ""), ("Device", "text", ""), ("Kind", "text", ""),
                        ("Destination", "text", ""), ("ATT&CK", "text", ""), ("What happened", None, "")])
    f_tbl = _table(_toolbar("Search findings…", [("sev", "All severities", bands), ("device", "All devices", f_devices), ("kind", "All kinds", kinds),
                                         ("tactic", "All ATT&CK tactics", [t for t in TACTIC_ORDER if any(primary_tactic(f) == t for f in findings)])]),
                   f_head, f_rows, "No findings: all traffic matches the baselines.", "findings-tbl")

    replay_html = ""
    if findings and result.t1 > result.t0:
        replay_html = (f'<div class="replay"><button class="btn sm" id="replay-play" type="button">Play</button>'
                       f'<input type="range" id="replay-range" min="{int(result.t0)}" max="{int(result.t1)}" value="{int(result.t1)}" step="1" aria-label="Replay time">'
                       f'<span id="replay-label" class="mono"></span><button class="btn sm" id="replay-reset" type="button">Show all</button></div>')

    vuln_html = _vuln_section(vulns, bands)
    fw_html = _framework_section(findings, vulns)
    eval_html = _eval_panel(extras.get("evaluation"))

    # ------------------------------------------------------------------ Alerts
    a_devices = sorted({a.device for a in alerts})
    a_rows = []
    for a in alerts:
        kind = a.kind.replace("_", " ").title()
        chans = "".join(f'<span class="tag">{esc(c)}</span>' for c in a.channels) or '<span class="dim">none</span>'
        det = (f'<div class="detail-grid"><div><h4>{esc(a.title)}</h4><p>{esc(a.message)}</p></div>'
               f'<div><h4>Details</h4>{_kv([("Alert ID", f"<code>{esc(a.id)}</code>"), ("Finding ID", f"<code>{esc(a.finding_id)}</code>"), ("Kind", esc(kind)), ("Sent via", chans)])}</div>'
               f'<div><h4>MITRE ATT&amp;CK</h4>{_tech_detail(a.techniques)}</div></div>')
        cells = [
            _td("Severity", _pill(a.severity), SEV_ORDER[a.severity]),
            _td("Time (UTC)", esc(fmt_time(a.time)), a.time, "mono"),
            _td("Device", f'<div class="dev"><b>{esc(a.device)}</b><span class="mono">{esc(a.device_ip)}</span></div>', a.device),
            _td("Kind", esc(kind), kind),
            _td("Destination", f'<code>{esc(a.destination)}</code>', a.destination),
            _td("Sent via", chans),
        ]
        attrs = (f'data-sev="{a.severity}" data-device="{esc(a.device, quote=True)}" '
                 f'data-search="{_search_blob(a.device, a.device_ip, kind, a.destination, a.title, a.message, a.severity, " ".join(a.channels))}"')
        a_rows.append(_row(attrs, cells, det, 6))
    a_head = _tbl_head([("Severity", "num", ""), ("Time (UTC)", "num", ""), ("Device", "text", ""), ("Kind", "text", ""),
                        ("Destination", "text", ""), ("Sent via", None, "")])
    a_tbl = _table(_toolbar("Search alerts…", [("sev", "All severities", bands), ("device", "All devices", a_devices)]),
                   a_head, a_rows, "No alerts were sent for this capture.")

    # ------------------------------------------------------------------ Inventory
    types = sorted({d.type for d in inv})
    roles = sorted({d.role for d in inv})
    i_rows = []
    for d in inv:
        r = by_risk.get(d.name)
        peers = sorted(d.external_peers)
        convo = d.flows_out + d.flows_in
        reg = "Registered" if d.managed else "Unregistered"
        det = (f'<div class="detail-grid"><div><h4>Identity</h4>{_kv([("MAC", f"<code>{esc(d.mac)}</code>"), ("Vendor", esc(d.vendor)), ("Role", esc(d.role)), ("First seen (UTC)", esc(fmt_time(d.first_seen))), ("Last seen (UTC)", esc(fmt_time(d.last_seen)))])}</div>'
               f'<div><h4>Traffic</h4>{_kv([("Flows initiated", esc(d.flows_out)), ("Flows received", esc(d.flows_in)), ("Bytes sent", esc(fmt_bytes(d.bytes_sent))), ("Bytes received", esc(fmt_bytes(d.bytes_recv)))])}</div>'
               f'<div><h4>Internet peers</h4>' + ("<ul>" + "".join(f"<li><code>{esc(p)}</code></li>" for p in peers) + "</ul>" if peers else '<p class="dim">No internet connections.</p>') + "</div></div>")
        cells = [
            _td("Device", f'<div class="dev"><b>{esc(d.name)}</b></div>' + (' <span class="pill q">quarantined</span>' if d.name in quarantined else ""), d.name),
            _td("IP", f'<span class="mono">{esc(d.ip)}</span>', d.ip),
            _td("Type", esc(d.type), d.type),
            _td("Vendor", esc(d.vendor), d.vendor),
            _td("Registration", '<span class="pill ok">Registered</span>' if d.managed else '<span class="pill critical">Unregistered</span>', int(d.managed)),
            _td("Conversations", f"{convo}", convo, "num"),
            _td("Internet peers", (", ".join(f"<code>{esc(p)}</code>" for p in peers) or '<span class="dim">-</span>')),
            _td("Risk", (_score_cell(r.score, r.band) if r else '<span class="dim">n/a (infrastructure)</span>'), r.score if r else -1),
        ]
        attrs = (f'data-type="{esc(d.type, quote=True)}" data-role="{esc(d.role, quote=True)}" data-reg="{reg}" '
                 f'data-search="{_search_blob(d.name, d.ip, d.mac, d.type, d.vendor, d.role, " ".join(peers))}"')
        i_rows.append(_row(attrs, cells, det, 8, d.name in quarantined))
    i_head = _tbl_head([("Device", "text", ""), ("IP", "text", ""), ("Type", "text", ""), ("Vendor", "text", ""), ("Registration", "num", ""),
                        ("Conversations", "num", "num"), ("Internet peers", None, ""), ("Risk", "num", "")])
    i_tbl = _table(_toolbar("Search name, IP, MAC, vendor…", [("type", "All types", types), ("role", "All roles", roles), ("reg", "Any registration", ["Registered", "Unregistered"])]),
                   i_head, i_rows, "No devices were seen in this capture.")

    # ------------------------------------------------------------------ Threat detection (charts from the real series)
    series_json, chart_html = {}, '<p class="empty">No traffic series available for this capture.</p>'
    s = result.series
    if s is not None:
        for d in sorted(s.bytes_out, key=lambda n: (-(by_risk[n].score if n in by_risk else -1), n)):
            dev = dev_by_name.get(d)
            limit = None
            if baseline is not None and settings is not None and dev is not None and baseline.has_type(dev.type):
                limit = float(threshold(baseline.types[dev.type]["volume"]["bytes_out"], "bytes_out", settings))
            series_json[d] = {"bytes": [float(v) for v in s.bytes_out[d]],
                              "novel": [float(v) for v in s.novel.get(d, [0] * len(s.bytes_out[d]))], "limit": limit}
    if series_json:
        default = top.device if top and top.device in series_json else next(iter(series_json))
        opts = "".join(f'<option value="{esc(n, quote=True)}"{" selected" if n == default else ""}>{esc(n)}'
                       f'{" (risk " + str(by_risk[n].score) + ")" if n in by_risk else ""}</option>' for n in series_json)
        sigpanels = ""
        for n in series_json:
            r = by_risk.get(n)
            if r is None:
                continue
            sg = "".join(f'<div class="sig"><span>{esc(lbl)}</span><span class="meter"><i style="width:{int(r.signals.get(k, 0) * 100)}%"></i></span>'
                         f'<span>{r.signals.get(k, 0):.2f}</span></div>' for k, lbl in SIGNALS)
            why = esc(r.reasons[0]) if r.reasons else "Traffic matches the baseline."
            sigpanels += (f'<div class="sigpanel" data-device="{esc(n, quote=True)}"><div class="detail-grid"><div class="detail"><h4>Risk {r.score} &middot; {esc(r.band)}</h4><p>{why}</p></div>'
                          f'<div class="detail"><h4>Signal strength (0 to 1)</h4>{sg}</div></div></div>')
        chart_html = f"""
<div class="panel"><div class="panel-head"><h2>Device under analysis</h2>
  <select class="sel" id="chart-device" aria-label="Device">{opts}</select><span class="hint" id="chart-device-meta"></span></div>
  <div class="panel-body">{sigpanels}</div></div>
<div class="grid-2">
  <div class="panel"><div class="panel-head"><h2>Connections outside the baseline</h2><span class="hint">per 5 minutes, UTC</span></div><div class="panel-body">
    <div class="chart-legend"><span><i style="background:#4c8dff"></i>Per-window connections to destinations the baseline has never seen</span></div>
    <div class="chart chart-wrap" id="chart-novel"></div>
    <p class="chart-note">A steady run of bars, one in almost every window, is the signature of beaconing.</p></div></div>
  <div class="panel"><div class="panel-head"><h2>Bytes sent</h2><span class="hint">per 5 minutes, UTC</span></div><div class="panel-body">
    <div class="chart-legend"><span><i style="background:#4c8dff"></i>Bytes sent</span><span><i style="background:#f2545b"></i>Above alert limit</span>
      <span id="limit-legend"><i class="line"></i>Alert limit for this device type</span></div>
    <div class="chart chart-wrap" id="chart-bytes"></div>
    <p class="chart-note" id="no-limit-note" style="display:none">No baseline exists for this device type, so no alert limit can be drawn.</p></div></div>
</div>
<script type="application/json" id="series-data">{_json({"t0": s.t0, "window": s.window, "devices": series_json})}</script>"""

    # ------------------------------------------------------------------ Quarantine
    q_cards = []
    for n, q in quarantined.items():
        r = by_risk.get(n)
        at = datetime.fromtimestamp(q["at"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if q.get("at") else "-"
        qs, rs = q.get("quarantine_script", ""), q.get("release_script", "")

        def script(label, p):
            return (f'<h4>{esc(label)}</h4><div class="script"><code>{esc(p)}</code>'
                    f'<button class="btn sm copy" data-copy="{esc(p, quote=True)}">Copy</button></div>') if p else ""
        q_cards.append(f"""<div class="qcard"><div class="qcard-head"><h3>{esc(n)}</h3><span class="pill q">quarantined</span>
  {_pill(r.band) if r else ""}<span class="dim mono">{esc(q.get("ip", ""))}</span></div>
  <div class="qcard-body"><div class="detail"><h4>Status</h4>{_kv([("State", "Quarantined"), ("Reason", esc(q.get("reason", "-"))), ("Quarantined at", esc(at)), ("Method", esc(q.get("method", "-"))), ("MAC", f"<code>{esc(q.get('mac', '-'))}</code>")])}</div>
  <div class="detail">{script("Quarantine script (review, then run on the gateway)", qs)}{script("Release script (removes the block)", rs)}
  <h4>Remediation</h4><ol class="steps"><li>Review the quarantine script, then run it on the gateway or firewall.</li><li>Investigate and clean or reflash the device; rotate its credentials.</li>
  <li>Run the release script, or <code>python -m iotmon release {esc(n)}</code>, once the device is clean.</li></ol></div></div></div>""")
    q_html = ("".join(q_cards) if q_cards else '<p class="empty panel">No devices are quarantined. Devices at or above the configured risk score are quarantined automatically; '
              'you can also run <code>python -m iotmon isolate &lt;device&gt;</code>.</p>')

    # ------------------------------------------------------------------ Shell
    if sev_counts["critical"]:
        status, sdot = "Critical threats detected", "critical"
    elif sev_counts["high"]:
        status, sdot = "High-risk activity", "high"
    elif findings:
        status, sdot = "Anomalies detected", "medium"
    else:
        status, sdot = "All systems normal", ""
    meta_range = f"{esc(fmt_time(result.t0))} to {esc(fmt_time(result.t1))} UTC" if result.flows else "no traffic"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    refresh_tag = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    mode = f"Live, refreshes every {int(refresh)}s" if refresh else "Snapshot"

    def nav(page, label, count=None, alert=False):
        c = f'<span class="count{" alert" if alert else ""}">{count}</span>' if count is not None else ""
        return f'<a href="#{page}" data-page="{page}" data-title="{esc(label)}">{_icon(page)}<span>{esc(label)}</span>{c}</a>'

    css = (ASSETS / "dashboard.css").read_text(encoding="utf-8")
    js = (ASSETS / "dashboard.js").read_text(encoding="utf-8")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh_tag}
<title>{esc(title)}</title><style>{css}</style></head><body>
<div class="app">
<aside class="sidebar"><div class="brand"><span class="brand-mark">{_icon("logo")}</span><div><b>{esc(title)}</b><span>Network behavior analytics</span></div></div>
<nav class="nav" aria-label="Main"><div class="nav-label">Monitor</div>
{nav("overview", "Overview")}{nav("inventory", "Device Inventory", len(inv))}{nav("threats", "Threat Detection")}
{nav("vulns", "Vulnerabilities", len(vulns), any(v.severity in ("high", "critical") for v in vulns))}{nav("frameworks", "Frameworks")}
<div class="nav-label">Response</div>
{nav("findings", "Findings", len(findings), bool(serious))}{nav("alerts", "Alerts", len(alerts))}{nav("quarantine", "Quarantined Devices", len(quarantined), bool(quarantined))}
</nav><div class="sidebar-foot">Capture<br><b>{meta_range}</b></div></aside>
<div class="scrim"></div>
<div class="content">
<header class="topbar"><button class="menu-btn" aria-label="Menu">{_icon("menu")}</button>
<div class="top-title" id="page-title">Overview<small>{esc(title)}</small></div>
<span class="chip"><span class="dot {sdot}"></span><b>{esc(status)}</b></span>
<span class="chip hide-sm">Range <b>{meta_range}</b></span>
<span class="chip hide-sm">Updated <b>{now} UTC</b></span>
<span class="chip hide-sm">{esc(mode)}</span>
<button class="btn" id="refresh" title="Reload this page (regenerate it with python -m iotmon detect ...)">{_icon("refresh")}Refresh</button></header>
<main>
<section class="page" data-page="overview"><div class="page-head"><h1>Overview</h1><p>Security posture of the monitored IoT network for the selected capture.</p></div>
<div class="kpis">{kpis}</div>
{attack_html}
{eval_html}
<div class="panel"><div class="panel-head"><h2>Device risk ranking</h2><span class="hint">Score 0-100. Low under 40, medium 40-69, high 70-84, critical 85+. Click a row for details.</span></div>{risk_tbl}</div></section>
<section class="page" data-page="inventory"><div class="page-head"><h1>Device Inventory</h1><p>Every device seen on the network and whether it is in the asset register.</p></div>
<div class="panel">{i_tbl}</div></section>
<section class="page" data-page="threats"><div class="page-head"><h1>Threat Detection</h1><p>Why a device is flagged, from the per-window traffic the detectors analyzed.</p></div>{chart_html}</section>
<section class="page" data-page="vulns"><div class="page-head"><h1>Vulnerabilities</h1><p>Rule-based analysis: known risky patterns seen in each device's traffic (passive, so these are indicators to verify).</p></div>
<div class="panel">{vuln_html}</div></section>
<section class="page" data-page="frameworks"><div class="page-head"><h1>Frameworks</h1><p>MITRE ATT&amp;CK, NIST and ISO/IEC 27001 mapped to what was found and to what this monitor does.</p></div>{fw_html}</section>
<section class="page" data-page="findings"><div class="page-head"><h1>Findings</h1><p>Everything the detectors found, merged into readable findings. Use the replay bar to watch them appear over time; "Mark as reviewed" is remembered in this browser.</p></div>
{replay_html}<div class="panel">{f_tbl}</div></section>
<section class="page" data-page="alerts"><div class="page-head"><h1>Alerts</h1><p>Each alert names the device and the destination IP.</p></div>
<div class="panel">{a_tbl}</div></section>
<section class="page" data-page="quarantine"><div class="page-head"><h1>Quarantined Devices</h1><p>Isolation never changes the network by itself: the scripts below are run by a person.</p></div>{q_html}</section>
</main></div></div>
<script>{js}</script></body></html>"""


def write_dashboard(path: str | Path, *args, **kwargs) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_dashboard(*args, **kwargs), encoding="utf-8")
    return p
