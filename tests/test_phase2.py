"""Phase 2 tests: beaconing, volume, risk, alerts, dashboard, isolation, monitor, evaluation."""
import dataclasses
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import numpy as np
import pytest

from iotmon.alerts import Alert, AlertManager, Channel, EmailChannel, FileChannel, WebhookChannel, build_alert
from iotmon.baseline import Baseline, learn
from iotmon.beacon import detect_beacons
from iotmon.cli import main as cli_main
from iotmon.config import load_config
from iotmon.dashboard import render_dashboard
from iotmon.detect import run_detection
from iotmon.evaluate import evaluate
from iotmon.flows import Flow, flows_from_pcap
from iotmon.inventory import build_inventory
from iotmon.isolate import apply_policy, commands, load_state, quarantine, release
from iotmon.monitor import analyze_capture, watch_directory
from iotmon.settings import load_settings
from iotmon.simulator import simulate

ALL = ["beacon", "beacon_slow", "exfil", "rogue", "inbound"]


class Capture(Channel):
    """Test channel that just remembers what it was sent."""
    name = "capture"

    def __init__(self, min_severity="low"):
        super().__init__({"min_severity": min_severity})
        self.got: list[Alert] = []

    def send(self, alert):
        self.got.append(alert)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("p2")
    cfg, settings = load_config(), load_settings()
    simulate(d / "train.pcap", 24, seed=42)
    simulate(d / "clean.pcap", 6, 24, seed=7)
    simulate(d / "attack.pcap", 6, 24, attack_at=1, seed=7, attacks=ALL)
    train = flows_from_pcap(str(d / "train.pcap"))
    baseline = Baseline(learn(train, build_inventory(train, cfg)))
    Baseline.save(baseline.data, d / "baseline.json")

    def run(name):
        fl = flows_from_pcap(str(d / name))
        return run_detection(fl, build_inventory(fl, cfg), baseline, settings), fl

    (clean, clean_flows), (attack, attack_flows) = run("clean.pcap"), run("attack.pcap")
    return {"dir": d, "cfg": cfg, "settings": settings, "baseline": baseline,
            "clean": clean, "attack": attack, "clean_flows": clean_flows}


def find(result, kind, device=None):
    return [f for f in result.findings if f.kind == kind and (device is None or f.device == device)]


# ---------------------------------------------------------------- detection
def test_clean_traffic_has_no_findings(env):
    assert env["clean"].findings == []
    assert all(r.score == 0 for r in env["clean"].risks)


def test_c2_beacon_caught_with_device_and_server(env):
    (b,) = find(env["attack"], "BEACONING", "thermostat-07")
    assert (b.peer, b.port, b.severity, b.peer_scope) == ("203.0.113.50", 4444, "critical", "external")
    assert 58 <= b.count <= 62                                     # 5 h of 5-minute beacons
    assert b.evidence["interval_median_s"] == pytest.approx(300, abs=10)
    assert b.detected_at > b.first_seen                           # needs several repeats before it is certain


def test_slow_jittery_beacon_still_caught(env):
    (b,) = find(env["attack"], "BEACONING", "smartlight-11")
    assert b.peer == "203.0.113.60"
    assert 0.1 < b.evidence["interval_cv"] < 0.35                  # +/-40% jitter, tolerated


def test_legitimate_periodic_traffic_is_not_a_beacon(env):
    # thermostats, cameras and lights are all highly periodic in clean traffic
    assert detect_beacons(env["clean_flows"], build_inventory(env["clean_flows"], env["cfg"]),
                          env["baseline"], env["settings"]) == []


def _flows(times, dst, dport, size=300, src_ip="10.20.0.14", src_mac="24:6f:28:aa:00:14", dst_mac="02:00:5e:00:00:01"):
    return [Flow(t, t + 1, "tcp", src_ip, 40000 + i, dst, dport, src_mac, dst_mac, 3, 2, size, 100)
            for i, t in enumerate(times)]


def _beacons(env, flows):
    return detect_beacons(flows, build_inventory(flows, env["cfg"]), env["baseline"], env["settings"])


def test_regular_timer_to_new_host_is_a_beacon(env):
    (b,) = _beacons(env, _flows([i * 120 for i in range(10)], "203.0.113.99", 4444))
    assert b.interval_median == pytest.approx(120) and b.confidence > 0.7


def test_one_missed_beacon_does_not_hide_the_pattern(env):
    times = [i * 120 for i in range(12) if i != 6]                 # one gap of 240 s
    assert len(_beacons(env, _flows(times, "203.0.113.99", 4444))) == 1


def test_random_timing_is_not_a_beacon(env):
    gaps = np.random.default_rng(1).exponential(120, 30)
    times = np.cumsum(gaps).tolist()
    assert _beacons(env, _flows(times, "203.0.113.99", 4444)) == []


def test_too_few_repeats_is_not_a_beacon(env):
    assert _beacons(env, _flows([0, 120, 240, 360], "203.0.113.99", 4444)) == []


def test_known_destination_is_never_a_beacon(env):
    # thermostat -> BMS 10.20.0.2:8883 is in the baseline, so a steady rhythm there is normal
    flows = _flows([i * 900 for i in range(10)], "10.20.0.2", 8883, dst_mac="02:00:5e:00:00:02")
    assert _beacons(env, flows) == []


def test_exfiltration_is_one_finding_naming_the_server(env):
    (v,) = find(env["attack"], "VOLUME_ANOMALY", "ipcam-03")
    assert v.peer == "198.51.100.99" and v.severity == "high"
    assert v.evidence["ratio"] > 10
    assert v.signals["new_destination"] == 1.0
    assert not [f for f in find(env["attack"], "NEW_DESTINATION", "ipcam-03") if f.peer == "198.51.100.99"]


def test_scan_of_internal_hosts_is_one_high_finding(env):
    (s,) = find(env["attack"], "UNAUTHORIZED_ATTEMPTS", "thermostat-07")
    assert s.severity == "high" and "10.20.0.9:22" in s.evidence["targets"] and s.count == 4


def test_rogue_device_is_flagged_without_noise(env):
    rogue = "unknown-10.20.0.99"
    assert [f.kind for f in env["attack"].findings if f.device == rogue] == ["UNMANAGED_DEVICE"]
    risk = next(r for r in env["attack"].risks if r.device == rogue)
    assert risk.score >= 70 and not risk.managed


def test_inbound_attempt_from_internet_is_reported(env):
    (i,) = find(env["attack"], "UNEXPECTED_INBOUND", "thermostat-08")
    assert i.peer == "203.0.113.77" and i.port == 23 and i.severity == "medium" and i.count == 6


# ---------------------------------------------------------------- risk
def test_risk_ranking(env):
    risks = {r.device: r for r in env["attack"].risks}
    assert env["attack"].risks[0].device == "thermostat-07"
    assert risks["thermostat-07"].band == "critical" and risks["thermostat-07"].score >= 85
    assert risks["ipcam-03"].band == "high"
    assert risks["smartlight-11"].band == "high"
    assert risks["thermostat-08"].band == "low"          # an unanswered probe from outside is noise
    assert risks["badge-reader-02"].score == 0


def test_more_independent_signals_means_higher_risk(env):
    risks = {r.device: r for r in env["attack"].risks}
    # thermostat-07 has three strong signals, ipcam-03 two: correlation bonus makes the difference
    assert sum(v >= 0.5 for v in risks["thermostat-07"].signals.values()) == 3
    assert risks["thermostat-07"].score > risks["ipcam-03"].score


def test_settings_can_change_the_outcome(env):
    quiet = load_settings()
    quiet["alerts"]["severity_overrides"] = {"UNEXPECTED_INBOUND": "low"}
    fl = flows_from_pcap(str(env["dir"] / "attack.pcap"))
    res = run_detection(fl, build_inventory(fl, env["cfg"]), env["baseline"], quiet)
    assert find(res, "UNEXPECTED_INBOUND")[0].severity == "low"


# ---------------------------------------------------------------- alerts
def test_alert_names_device_ip_and_destination(env):
    (b,) = find(env["attack"], "BEACONING", "thermostat-07")
    a = build_alert(b)
    for needle in ("thermostat-07", "10.20.0.14", "203.0.113.50", "CRITICAL", "isolate thermostat-07"):
        assert needle in a.message


def test_min_severity_filters_alerts(env):
    st = load_settings()
    st["alerts"]["min_severity"] = "high"
    cap = Capture()
    sent = AlertManager(st, [cap]).process(env["attack"].findings)
    assert {a.severity for a in sent} <= {"high", "critical"} and len(sent) == 5     # inbound (medium) dropped


def test_same_alert_is_not_repeated_but_escalation_is(env):
    cap = Capture()
    mgr = AlertManager(env["settings"], [cap])
    f = find(env["attack"], "UNAUTHORIZED_ATTEMPTS")[0]
    assert len(mgr.process([f])) == 1
    assert mgr.process([f]) == [] and mgr.suppressed == 1
    worse = dataclasses.replace(f, severity="critical")
    assert len(mgr.process([worse])) == 1


def test_alert_state_survives_restart(env, tmp_path):
    state = tmp_path / "state.json"
    f = find(env["attack"], "BEACONING", "thermostat-07")[0]
    AlertManager(env["settings"], [Capture()], state).process([f])
    assert AlertManager(env["settings"], [Capture()], state).process([f]) == []


def test_each_channel_has_its_own_minimum_severity(env):
    everything, only_critical = Capture(), Capture(min_severity="critical")
    AlertManager(env["settings"], [everything, only_critical]).process(env["attack"].findings)
    assert len(everything.got) > len(only_critical.got) > 0
    assert {a.severity for a in only_critical.got} == {"critical"}


def test_file_channel_writes_json_lines(env, tmp_path):
    path = tmp_path / "out" / "alerts.jsonl"
    AlertManager(env["settings"], [FileChannel({"path": str(path)})]).process(env["attack"].findings)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 6 and {"device", "device_ip", "destination", "severity"} <= set(rows[0])


def test_webhook_channel_posts_json(env):
    got = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.handle_request, daemon=True).start()
    f = find(env["attack"], "BEACONING", "thermostat-07")[0]
    ch = WebhookChannel({"url": f"http://127.0.0.1:{server.server_port}/hook", "payload_key": "text"})
    ch.send(build_alert(f))
    server.server_close()
    assert "203.0.113.50" in got["body"]["text"]


def test_email_channel_sends_message(env, monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent["host"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            sent["tls"] = True

        def login(self, u, p):
            sent["login"] = (u, p)

        def send_message(self, msg):
            sent["msg"] = msg

    monkeypatch.setattr("iotmon.alerts.smtplib.SMTP", FakeSMTP)
    monkeypatch.setenv("U", "user")
    monkeypatch.setenv("P", "secret")
    cfg = {"smtp_host": "mail.test", "smtp_port": 587, "starttls": True, "username_env": "U", "password_env": "P",
           "from": "iotmon@test", "to": ["a@test", "b@test"]}
    EmailChannel(cfg).send(build_alert(find(env["attack"], "BEACONING", "thermostat-07")[0]))
    assert sent["tls"] and sent["login"] == ("user", "secret") and sent["host"] == ("mail.test", 587)
    assert sent["msg"]["To"] == "a@test, b@test" and "thermostat-07" in sent["msg"]["Subject"]


def test_a_failing_channel_does_not_block_the_others(env, tmp_path):
    broken = WebhookChannel({"url": "http://127.0.0.1:9/nope", "timeout": 1})
    good = Capture()
    mgr = AlertManager(env["settings"], [broken, good])
    sent = mgr.process(env["attack"].findings[:1])
    assert len(good.got) == 1 and sent[0].channels == ["capture"]
    assert mgr.errors and mgr.errors[0][0] == "webhook"


# ---------------------------------------------------------------- dashboard
def test_dashboard_shows_the_story(env):
    alerts = AlertManager(env["settings"], [Capture()]).process(env["attack"].findings)
    page = render_dashboard(env["attack"], alerts, {}, env["baseline"], env["settings"])
    for needle in ("thermostat-07", "203.0.113.50", "198.51.100.99", 'class="pill critical"', "Device risk ranking",
                   "UNREGISTERED device 10.20.0.99", "<svg"):
        assert needle in page
    assert "http://" not in page and "https://" not in page         # fully offline, nothing external to load


def test_dashboard_escapes_hostile_text(env):
    evil = dataclasses.replace(env["attack"].findings[0], summary="<script>alert(1)</script>")
    page = render_dashboard(dataclasses.replace(env["attack"], findings=[evil]), [], {})
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_dashboard_marks_quarantined_devices(env, tmp_path):
    entry = quarantine("thermostat-07", "10.20.0.14", method="iptables", state_file=tmp_path / "q.json",
                       script_dir=tmp_path / "s", reason="test")
    page = render_dashboard(env["attack"], [], {"thermostat-07": entry})
    assert "quarantined" in page and "quarantine_thermostat-07.sh" in page


# ---------------------------------------------------------------- isolation
def test_quarantine_writes_reviewable_scripts_and_state(tmp_path):
    entry = quarantine("thermostat-07", "10.20.0.14", "aa:bb", "beaconing", "iptables", tmp_path / "q.json", tmp_path / "s")
    script = open(entry["quarantine_script"], encoding="utf-8").read()
    assert "iptables -I FORWARD 1 -s 10.20.0.14 -j DROP" in script and "REVIEW BEFORE RUNNING" in script
    assert "iptables -D FORWARD -s 10.20.0.14 -j DROP" in open(entry["release_script"], encoding="utf-8").read()
    assert "thermostat-07" in load_state(tmp_path / "q.json")
    assert release("thermostat-07", tmp_path / "q.json")["ip"] == "10.20.0.14"
    assert load_state(tmp_path / "q.json") == {} and release("thermostat-07", tmp_path / "q.json") is None


def test_isolation_methods():
    assert "New-NetFirewallRule" in commands("cam", "10.0.0.5", "windows")[0]
    assert any("iot_quarantine" in c for c in commands("cam", "10.0.0.5", "nftables"))
    with pytest.raises(ValueError):
        commands("cam", "10.0.0.5", "magic")


def test_auto_quarantine_respects_switch_and_threshold(env, tmp_path):
    st = load_settings()
    st["response"].update(state_file=str(tmp_path / "q.json"), script_dir=str(tmp_path / "s"),
                          auto_quarantine=False, quarantine_min_score=100)
    assert apply_policy(env["attack"].risks, st) == []              # switch off: nothing happens
    st["response"]["auto_quarantine"] = True
    done = apply_policy(env["attack"].risks, st)
    assert done == ["thermostat-07"]                                # only the score-100 device
    assert apply_policy(env["attack"].risks, st) == []              # already quarantined: not repeated
    assert list(load_state(st["response"]["state_file"])) == ["thermostat-07"]
    st["response"]["quarantine_min_score"] = 70                     # lower threshold catches more
    more = apply_policy(env["attack"].risks, st)
    assert {"ipcam-03", "smartlight-11"} <= set(more) and "badge-reader-02" not in more


# ---------------------------------------------------------------- pipeline / CLI
def test_analyze_capture_runs_everything(env, tmp_path):
    st = load_settings()
    st["response"].update(state_file=str(tmp_path / "q.json"), script_dir=str(tmp_path / "s"))
    cap = Capture()
    result, alerts, q = analyze_capture(env["dir"] / "attack.pcap", env["baseline"], env["cfg"], st,
                                        AlertManager(st, [cap]), tmp_path / "dash.html")
    assert len(alerts) == 6 == len(cap.got)
    assert q == ["thermostat-07"]                                   # score 100 -> auto-quarantined
    page = (tmp_path / "dash.html").read_text(encoding="utf-8")
    assert "thermostat-07" in page and "quarantined" in page and (tmp_path / "s" / "quarantine_thermostat-07.sh").exists()


def test_watch_directory_processes_each_new_capture_once(env, tmp_path):
    inbox = tmp_path / "in"
    inbox.mkdir()
    shutil.copy(env["dir"] / "clean.pcap", inbox / "a_clean.pcap")
    shutil.copy(env["dir"] / "attack.pcap", inbox / "b_attack.pcap")
    st = load_settings()
    st["response"].update(state_file=str(tmp_path / "q.json"), script_dir=str(tmp_path / "s"))
    cap, seen = Capture(), []
    n = watch_directory(inbox, env["baseline"], env["cfg"], st, AlertManager(st, [cap]), tmp_path / "d.html", once=True,
                        on_result=lambda p, r, a, q: seen.append((p.name, len(a))))
    assert n == 2 and seen == [("a_clean.pcap", 0), ("b_attack.pcap", 6)]


def test_cli_detect_prints_report_and_exits_nonzero_on_serious_findings(env, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli_main(["detect", str(env["dir"] / "attack.pcap"), "--baseline", str(env["dir"] / "baseline.json"),
                  "--dashboard", "dash.html", "--no-alerts"])
    out = capsys.readouterr().out
    assert e.value.code == 1 and "=== FINDINGS (6) ===" in out and "thermostat-07" in out
    assert (tmp_path / "dash.html").exists()


def test_cli_detect_on_clean_traffic_exits_zero(env, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli_main(["detect", str(env["dir"] / "clean.pcap"), "--baseline", str(env["dir"] / "baseline.json"), "--no-alerts"])
    assert "none - all traffic matches the baselines" in capsys.readouterr().out


def test_cli_isolate_and_release(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli_main(["isolate", "thermostat-07"])
    assert "QUARANTINED" in capsys.readouterr().out and (tmp_path / "data" / "quarantine.json").exists()
    cli_main(["quarantined"])
    assert "thermostat-07" in capsys.readouterr().out
    cli_main(["release", "thermostat-07"])
    assert "released" in capsys.readouterr().out


# ---------------------------------------------------------------- evaluation
def test_evaluation_scores_detection_against_ground_truth(tmp_path):
    res = evaluate(tmp_path, scenarios=["beacon", "exfil"], clean_runs=1, test_hours=3)
    s = res["summary"]
    assert s["detected"] == 2 and s["recall"] == 1.0
    assert s["false_positives"] == 0 and s["precision"] == 1.0
    assert all(r["time_to_detect_s"] is not None and r["time_to_detect_s"] < 3600 for r in res["scenarios"])
