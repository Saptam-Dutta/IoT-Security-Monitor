"""Rule-based vulnerability analysis + the framework mapping tables."""
import pytest

from iotmon.frameworks import CATALOG, FINDING_CONTROLS, TOOL_CONTROLS, controls_for_finding, coverage
from iotmon.iot23 import build_config
from iotmon.inventory import build_inventory
from iotmon.mitre import TECHNIQUES
from iotmon.vuln import analyse, load_rules
from iotmon.flows import Flow
from iotmon.zeek import pseudo_mac

DEV = "192.168.1.50"


def fl(src, dst, dport, proto="tcp", answered=True, t=0.0, sport=40000):
    return Flow(start=t, end=t + 1, proto=proto, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
                src_mac=pseudo_mac(src), dst_mac=pseudo_mac(dst), pkts_fwd=1, pkts_rev=1 if answered else 0,
                bytes_fwd=60, bytes_rev=60 if answered else 0)


def run(flows):
    cfg = build_config(flows, DEV, "cam", "camera")
    return {v.rule_id: v for v in analyse(flows, build_inventory(flows, cfg))}


def test_every_rule_is_valid_and_references_real_attack_and_control_ids():
    rules = load_rules()
    assert len(rules) >= 10
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert all(t in TECHNIQUES for t in r.get("attack", [])), r["id"]
        assert all(c in CATALOG for c in r.get("nist", []) + [str(i) for i in r.get("iso", [])]), r["id"]
        assert r.get("recommendation"), r["id"]


def test_telnet_answering_is_flagged():
    got = run([fl("203.0.113.9", DEV, 23, sport=5555)])
    assert "VR-01" in got and got["VR-01"].severity == "high"
    assert got["VR-01"].evidence["matching_flows"] == 1


def test_unanswered_telnet_does_not_fire_the_exposed_service_rule():
    got = run([fl("203.0.113.9", DEV, 23, answered=False, t=i) for i in range(5)])
    assert "VR-01" not in got and "VR-02" in got        # but the attempts are still reported


def test_cleartext_http_management_and_mqtt():
    got = run([fl("192.168.1.9", DEV, 8080), fl(DEV, "192.168.1.10", 1883)])
    assert "VR-04" in got and "VR-05" in got


def test_device_scanning_the_internet_is_critical():
    flows = [fl(DEV, f"203.0.113.{i}", 23, answered=False, t=i) for i in range(1, 41)]
    got = run(flows)
    assert got["VR-09"].severity == "critical" and got["VR-09"].evidence["distinct_peers"] == 40
    assert "VR-10" in got


def test_a_few_telnet_probes_out_is_not_a_scan():
    got = run([fl(DEV, f"203.0.113.{i}", 23, answered=False, t=i) for i in range(1, 4)])
    assert "VR-09" not in got


def test_ordinary_traffic_triggers_nothing():
    flows = [fl(DEV, "198.51.100.10", 443, t=i) for i in range(50)] + [fl(DEV, "192.168.1.1", 53, "udp", t=i) for i in range(50)]
    assert run(flows) == {}


def test_irc_ports_are_matched_by_range():
    assert "VR-11" in run([fl(DEV, "198.51.100.5", 6667)])


def test_findings_are_sorted_worst_first_and_carry_tags():
    flows = [fl(DEV, f"203.0.113.{i}", 23, answered=False, t=i) for i in range(1, 41)] + [fl("192.168.1.9", DEV, 8080)]
    vulns = analyse(flows, build_inventory(flows, build_config(flows, DEV, "cam", "camera")))
    assert vulns[0].severity == "critical"
    v = vulns[0]
    assert v.techniques() and v.nist and v.iso and v.as_dict()["rule_id"] == v.rule_id


def test_bad_rule_file_is_rejected(tmp_path):
    p = tmp_path / "r.yaml"
    p.write_text("rules:\n  - id: X\n    title: t\n    severity: nope\n    direction: in\n")
    with pytest.raises(ValueError):
        load_rules(p)


def test_framework_tables_are_consistent():
    for kind, ids in FINDING_CONTROLS.items():
        assert all(c in CATALOG for c in ids), kind
    assert set(TOOL_CONTROLS) <= set(CATALOG)
    assert {c for c in CATALOG} - set(TOOL_CONTROLS) == set()          # every control states what the tool does about it
    assert {r["status"] for r in coverage([], [])} <= {"Implemented", "Partial", "Not covered"}


def test_every_finding_kind_has_controls():
    from tests.test_mitre import ALL_KINDS, finding
    for k in ALL_KINDS:
        cs = controls_for_finding(finding(k))
        assert cs and {c["framework"].split()[0] for c in cs} & {"NIST"} and any(c["framework"].startswith("ISO") for c in cs), k
