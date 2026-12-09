"""End-to-end tests: simulate -> parse -> inventory -> baseline -> deviations."""
import json

import pytest

from iotmon.baseline import Baseline, learn
from iotmon.check import find_deviations
from iotmon.config import load_config
from iotmon.flows import Flow, flows_from_pcap
from iotmon.inventory import build_inventory
from iotmon.simulator import C2_PORT, C2_SERVER, simulate


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("cap")
    cfg = load_config()
    simulate(d / "train.pcap", hours=24, seed=42)
    simulate(d / "clean.pcap", hours=4, start_hour=24, seed=7)
    simulate(d / "attack.pcap", hours=4, start_hour=24, attack_at=1, seed=7)
    train = flows_from_pcap(str(d / "train.pcap"))
    baseline = Baseline(learn(train, build_inventory(train, cfg)))

    def check(name):
        fl = flows_from_pcap(str(d / name))
        return find_deviations(fl, build_inventory(fl, cfg), baseline)

    return {"cfg": cfg, "dir": d, "train": train, "baseline": baseline, "check": check}


def test_simulation_is_reproducible(tmp_path):
    simulate(tmp_path / "a.pcap", hours=1, seed=1)
    simulate(tmp_path / "b.pcap", hours=1, seed=1)
    assert (tmp_path / "a.pcap").read_bytes() == (tmp_path / "b.pcap").read_bytes()


def test_inventory_finds_all_nine_devices_and_none_unmanaged(env):
    inv = build_inventory(env["train"], env["cfg"])
    assert len(inv) == 9
    assert all(d.managed for d in inv.values())
    assert inv["10.20.0.14"].vendor == "Espressif"


def test_thermostat_baseline_is_local_only_and_periodic(env):
    t = env["baseline"].types["thermostat"]
    assert t["internet_facing"] is False
    assert sorted(t["devices"]) == ["thermostat-07", "thermostat-08"]    # one baseline per TYPE
    mqtt = next(d for d in t["destinations"] if d["port"] == 8883)
    assert mqtt["scope"] == "internal"
    assert mqtt["interval_median_s"] == pytest.approx(900, rel=0.05)
    assert mqtt["interval_cv"] < 0.1                                        # machine-like schedule


def test_camera_baseline_knows_its_vendor_cloud(env):
    cam = env["baseline"].types["ip_camera"]
    assert cam["internet_facing"] is True
    assert any(d["peer"] == "198.51.100.20" and d["port"] == 443 for d in cam["destinations"])


def test_badge_reader_events_are_irregular_but_heartbeat_is_periodic(env):
    dests = {d["port"]: d for d in env["baseline"].types["badge_reader"]["destinations"]}
    assert dests[9000]["interval_cv"] < 0.05
    assert dests[443]["interval_cv"] > 1.0


def test_clean_traffic_raises_no_deviations(env):
    assert env["check"]("clean.pcap") == []


def test_c2_beaconing_and_probes_are_detected_on_the_right_device(env):
    devs = env["check"]("attack.pcap")
    assert {d.device for d in devs} == {"thermostat-07"}                    # nobody else flagged
    c2 = next(d for d in devs if d.peer == C2_SERVER)
    assert (c2.kind, c2.port, c2.peer_scope) == ("NEW_DESTINATION", C2_PORT, "external")
    assert 35 <= c2.count <= 37                                             # 3 h of beacons / 5 min = 36
    truth = json.loads((env["dir"] / "attack.labels.json").read_text())[0]
    assert c2.first_seen == pytest.approx(truth["start"], abs=5)            # caught at the first beacon
    probes = [d for d in devs if d.peer_scope == "internal"]
    assert {d.port for d in probes} == {22, 445, 3389}
    assert all(d.unanswered == d.count for d in probes)                     # nobody answered


def test_alerts_are_grouped_not_one_per_packet(env):
    devs = env["check"]("attack.pcap")
    assert len(devs) <= 6                                                   # 1 beacon group + 4 probes


def _flow(src_ip, src_mac, dst_ip, dst_mac, dport, t=0.0):
    return Flow(t, t + 1, "tcp", src_ip, 40000, dst_ip, dport, src_mac, dst_mac, 3, 3, 300, 300)


def test_known_host_new_service_is_new_port(env):
    cfg = env["cfg"]
    flows = [_flow("10.20.0.14", "24:6f:28:aa:00:14", "10.20.0.2", "02:00:5e:00:00:02", 22)]
    devs = find_deviations(flows, build_inventory(flows, cfg), env["baseline"])
    assert [d.kind for d in devs] == ["NEW_PORT"]


def test_unknown_device_on_the_subnet_is_flagged_unmanaged(env):
    cfg = env["cfg"]
    flows = [_flow("10.20.0.99", "de:ad:be:ef:00:99", "10.20.0.1", "02:00:5e:00:00:01", 53)]
    devs = find_deviations(flows, build_inventory(flows, cfg), env["baseline"])
    assert [d.kind for d in devs] == ["UNMANAGED_DEVICE"]


def test_unexpected_inbound_connection_to_thermostat(env):
    cfg = env["cfg"]
    flows = [_flow("198.51.100.200", "02:00:5e:00:00:01", "10.20.0.14", "24:6f:28:aa:00:14", 23)]
    devs = find_deviations(flows, build_inventory(flows, cfg), env["baseline"])
    assert [d.kind for d in devs] == ["UNEXPECTED_INBOUND"]


def test_labels_file_written_for_attack_captures(env):
    labels = json.loads((env["dir"] / "attack.labels.json").read_text())
    assert labels[0]["device"] == "thermostat-07" and labels[0]["c2_ip"] == C2_SERVER
