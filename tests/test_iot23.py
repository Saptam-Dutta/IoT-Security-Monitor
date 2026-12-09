"""IoT-23 pipeline: runs end to end on the SYNTHETIC IoT-23-format sample (proves the code, not the results)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from iotmon import iot23
from iotmon.dashboard import render_dashboard
from iotmon.settings import load_settings
from iotmon.cli import main
from tools.make_zeek_sample import make

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    d = tmp_path_factory.mktemp("iot23")
    make(d)
    return d


@pytest.fixture(scope="module")
def results(sample):
    return {r["capture"]: r for r in iot23.run_all(sample, load_settings())}


def test_discovers_captures_in_bro_folders(sample):
    assert [n for n, _ in iot23.discover(sample)] == ["SAMPLE-Benign-1", "SAMPLE-Mirai-1", "SAMPLE-Telnet-1"]


def test_monitored_device_is_the_top_private_talker(results):
    assert results["SAMPLE-Mirai-1"]["device_ip"] == "192.168.1.60"
    assert results["SAMPLE-Benign-1"]["device_ip"] == "192.168.1.50"


def test_benign_capture_is_not_flagged(results):
    r = results["SAMPLE-Benign-1"]
    assert r["truth"] == "benign" and not r["device_flagged"] and r["alertable_findings"] == 0
    assert r["false_alarms_per_day"] == 0


def test_infected_device_is_detected_with_labelled_scoring(results):
    r = results["SAMPLE-Mirai-1"]
    assert r["truth"] == "malicious" and r["device_flagged"] and r["max_risk"] >= 70
    assert r["recall"] >= 0.9 and r["precision"] >= 0.9
    assert r["time_to_detect_s"] is not None and r["time_to_detect_s"] < 120
    assert set(r["detail_labels"]) >= {"PartOfAHorizontalPortScan", "C&C"}
    assert r["baseline"].startswith("learned")


def test_vulnerability_rules_fire_on_the_right_captures(results):
    ids = lambda n: {v["rule_id"] for v in results[n]["vulnerabilities"]}
    assert {"VR-09", "VR-10"} <= ids("SAMPLE-Mirai-1")
    assert {"VR-01", "VR-02"} <= ids("SAMPLE-Telnet-1")
    assert ids("SAMPLE-Benign-1") == set()


def test_overall_summary(results):
    o = iot23.overall(list(results.values()))
    assert o["malicious_captures"] == 2 and o["malicious_detected"] == 2 and o["benign_flagged"] == 0
    text = iot23.format_report(list(results.values()))
    assert "SAMPLE-Mirai-1" in text and "Flow-level precision" in text


def test_cold_start_when_there_is_no_benign_training_traffic(sample, tmp_path):
    """A capture that is malicious from its first flow still gets analysed (no baseline, behaviour rules only)."""
    src = sample / "SAMPLE-Mirai-1" / "bro" / "conn.log.labeled"
    lines = [l for l in src.read_text().splitlines() if l.startswith("#") or "Malicious" in l]
    d = tmp_path / "ALL-BAD-1"
    d.mkdir()
    (d / "conn.log.labeled").write_text("\n".join(lines) + "\n")
    r = iot23.run_all(tmp_path, load_settings())[0]
    assert r["baseline"].startswith("cold start")
    assert r["device_flagged"] and r["recall"] > 0.5


def test_dashboard_renders_with_vulns_frameworks_and_evaluation(results):
    r = results["SAMPLE-Mirai-1"]
    o = r["_objects"]
    html = render_dashboard(o["result"], [], {}, o["baseline"], load_settings(), None, title="t", vulns=o["vulns"], extras={"evaluation": r})
    for needle in ('data-page="vulns"', 'data-page="frameworks"', "VR-09", "NIST CSF 2.0", "ISO 27001:2022", "Ground-truth evaluation",
                   'id="replay-range"', "data-ack="):
        assert needle in html, needle
    assert "<script>" in html and html.count("</html>") == 1


def test_dashboard_still_renders_without_the_new_inputs(results):
    o = results["SAMPLE-Benign-1"]["_objects"]
    html = render_dashboard(o["result"], [], {}, o["baseline"], load_settings())
    assert "No rule matched" in html


def test_cli_iot23_writes_results_and_dashboards(sample, tmp_path, capsys):
    main(["iot23", str(sample), "--out", str(tmp_path / "out")])
    out = capsys.readouterr().out
    assert "SYNTHETIC" in out and "Malicious captures detected (evaluable only): 2 / 2" in out
    data = json.loads((tmp_path / "out" / "iot23_results.json").read_text())
    assert len(data["results"]) == 3 and data["overall"]["malicious_detected"] == 2
    assert (tmp_path / "out" / "dashboards" / "SAMPLE-Mirai-1.html").exists()


def test_cli_vuln_command_on_conn_log(sample, capsys):
    with pytest.raises(SystemExit) as e:
        main(["vuln", str(sample / "SAMPLE-Mirai-1" / "bro" / "conn.log.labeled")])
    assert e.value.code == 1 and "VR-09" in capsys.readouterr().out


def test_missing_folder_gives_a_helpful_message(tmp_path):
    with pytest.raises(SystemExit) as e:
        main(["iot23", str(tmp_path / "nope")])
    assert "does not exist" in str(e.value)
