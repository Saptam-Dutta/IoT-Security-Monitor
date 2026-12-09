"""The 20-device fleet: bigger network, new device types, four new attacks, and no new false alarms."""
import pytest

from iotmon.baseline import Baseline, learn
from iotmon.config import load_config
from iotmon.detect import SEV_RANK, run_detection
from iotmon.flows import flows_from_pcap
from iotmon.fleet import FLEET_CONFIG
from iotmon.inventory import build_inventory
from iotmon.settings import load_settings
from iotmon.simulator import ALL_ATTACKS, FLEET_ATTACKS, simulate


def test_fleet_register_is_consistent():
    cfg = load_config(FLEET_CONFIG)
    assert len(cfg.assets) == 20 and len([a for a in cfg.assets if a.role == "iot"]) == 16
    assert len({a.ip for a in cfg.assets}) == 20 and len({a.mac for a in cfg.assets}) == 20
    assert {"smart_plug", "printer", "smart_lock", "env_sensor", "display"} <= {a.type for a in cfg.assets}


def test_fleet_attacks_need_the_fleet_register(tmp_path):
    with pytest.raises(ValueError, match="devices_fleet"):
        simulate(tmp_path / "x.pcap", 1, 0, 0.1, 1, attacks=["mirai"])
    assert set(FLEET_ATTACKS) <= set(ALL_ATTACKS)


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    d = tmp_path_factory.mktemp("fleet")
    cfg, st = load_config(FLEET_CONFIG), load_settings()
    simulate(d / "train.pcap", 24, seed=900, config_path=FLEET_CONFIG)
    tf = flows_from_pcap(str(d / "train.pcap"))
    base = Baseline(learn(tf, build_inventory(tf, cfg), st["detection"]["window_seconds"]))

    def analyse(name, attacks):
        simulate(d / f"{name}.pcap", 6, 24, 1.0 if attacks else None, 7, FLEET_CONFIG, attacks)
        fl = flows_from_pcap(str(d / f"{name}.pcap"))
        return run_detection(fl, build_inventory(fl, cfg), base, st)
    return {"clean": analyse("clean", None), "attack": analyse("attack", list(FLEET_ATTACKS))}


def test_clean_fleet_traffic_raises_no_alerts(fleet):
    """16 devices, including a signage player that downloads ~300 KB every 10 minutes: still silent."""
    alertable = [f for f in fleet["clean"].findings if SEV_RANK[f.severity] >= SEV_RANK["medium"]]
    assert alertable == []


def test_internet_wide_scan_is_one_finding_not_dozens(fleet):
    f = [x for x in fleet["attack"].findings if x.kind == "OUTBOUND_SCAN"]
    assert len(f) == 1 and f[0].device == "smartplug-21" and f[0].severity == "critical"
    assert f[0].evidence["distinct_hosts"] >= 30
    assert not [x for x in fleet["attack"].findings if x.kind == "NEW_DESTINATION" and x.device == "smartplug-21"]


def test_each_fleet_attack_is_found_by_the_expected_detector(fleet):
    kinds = lambda dev: {f.kind for f in fleet["attack"].findings if f.device == dev}
    assert {"UNEXPECTED_INBOUND", "OUTBOUND_SCAN", "BEACONING"} <= kinds("smartplug-21")
    assert {"UNEXPECTED_INBOUND", "VOLUME_ANOMALY"} <= kinds("ipcam-04")
    assert "UNAUTHORIZED_ATTEMPTS" in kinds("printer-02")
    assert "VOLUME_ANOMALY" in kinds("smartlock-41")
    one_flood = [f for f in fleet["attack"].findings if f.kind == "VOLUME_ANOMALY" and f.device == "smartlock-41"]
    assert len(one_flood) == 1                                           # bytes + connection spikes merged


def test_scanning_devices_cannot_hide_in_a_low_band(fleet):
    risks = {r.device: r for r in fleet["attack"].risks}
    assert risks["printer-02"].score >= 70 and risks["smartplug-21"].band == "critical"
    assert risks["envsensor-31"].score == 0 and risks["signage-51"].score == 0
