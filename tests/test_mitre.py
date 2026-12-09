"""MITRE ATT&CK mapping: every finding kind maps to a real, labelled technique, and it reaches alerts and the dashboard."""
import pytest

from iotmon.alerts import AlertManager
from iotmon.baseline import Baseline, learn
from iotmon.config import load_config
from iotmon.dashboard import render_dashboard
from iotmon.detect import Finding, run_detection
from iotmon.flows import flows_from_pcap
from iotmon.inventory import build_inventory
from iotmon.mitre import TACTIC_ORDER, TECHNIQUES, techniques_for
from iotmon.settings import load_settings
from iotmon.simulator import simulate

ALL_KINDS = ["BEACONING", "RHYTHM_ANOMALY", "OUTBOUND_SCAN", "NEW_DESTINATION", "NEW_PORT", "UNAUTHORIZED_ATTEMPTS",
             "UNEXPECTED_INBOUND", "VOLUME_ANOMALY", "UNMANAGED_DEVICE"]


def finding(kind, scope="external", port=443, evidence=None):
    return Finding(id="x", kind=kind, severity="high", device="d", device_ip="10.0.0.1", device_type="t", peer="1.2.3.4",
                   port=port, proto="tcp", peer_scope=scope, first_seen=0, last_seen=1, detected_at=1, count=3,
                   summary="s", signals={}, evidence=evidence or {})


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_every_finding_kind_maps_to_a_known_technique(kind):
    techs = techniques_for(finding(kind))
    assert techs, kind
    for t in techs:
        assert t["id"] in TECHNIQUES and t["tactic"] in TACTIC_ORDER and t["name"] and t["why"]


def test_mappings_follow_the_behavior():
    ids = lambda f: [t["id"] for t in techniques_for(f)]
    assert ids(finding("BEACONING")) == ["T1071"]
    assert ids(finding("UNEXPECTED_INBOUND", port=23)) == ["T1110"]
    assert ids(finding("UNEXPECTED_INBOUND", port=8080)) == ["T1190"]
    assert ids(finding("UNEXPECTED_INBOUND", "internal", port=22)) == ["T1046"]      # victim of an internal scan, not a brute force
    assert ids(finding("UNAUTHORIZED_ATTEMPTS", "internal", evidence={"targets": ["a:1", "b:2", "c:3"]})) == ["T1046"]
    assert ids(finding("VOLUME_ANOMALY", evidence={"metric": "bytes_out"})) == ["T1041"]
    assert ids(finding("VOLUME_ANOMALY", evidence={"metric": "flows"})) == ["T1498"]
    assert ids(finding("UNMANAGED_DEVICE", "")) == ["T1200"]
    assert techniques_for(finding("SOMETHING_NEW")) == []                    # unknown kinds never crash


def test_techniques_reach_alerts_and_the_offline_dashboard(tmp_path):
    cfg, st = load_config(), load_settings()
    simulate(tmp_path / "train.pcap", 24, seed=900)
    tf = flows_from_pcap(str(tmp_path / "train.pcap"))
    base = Baseline(learn(tf, build_inventory(tf, cfg), st["detection"]["window_seconds"]))
    simulate(tmp_path / "a.pcap", 6, 24, 1.0, 7, attacks=["beacon", "exfil", "rogue", "inbound"])
    flows = flows_from_pcap(str(tmp_path / "a.pcap"))
    res = run_detection(flows, build_inventory(flows, cfg), base, st)

    class Sink:
        name = "console"
        min_rank = 0
        got = []

        def send(self, a):
            self.got.append(a)
    st["alerts"]["dedupe_seconds"] = 0
    alerts = AlertManager(st, [Sink()], state_path=str(tmp_path / "state.json")).process(res.findings)
    assert alerts and all(a.techniques for a in alerts) and all("ATT&CK:" in a.message for a in alerts)
    page = render_dashboard(res, alerts, {}, base, st)
    for needle in ("T1071", "T1041", "T1200", "T1110", "Command and Control", "MITRE ATT&amp;CK"):
        assert needle in page
    assert "https://" not in page and "http://" not in page                  # offline: IDs only, no web links
