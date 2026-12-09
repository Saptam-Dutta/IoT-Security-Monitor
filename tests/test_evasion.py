"""Adversarial tests: an attacker who hides behind a known server, randomizes timing or steals data slowly."""
import copy

import pytest

from iotmon.baseline import Baseline, learn
from iotmon.config import load_config
from iotmon.detect import run_detection
from iotmon.evaluate import _matches
from iotmon.evasion import EvasionSimulator
from iotmon.flows import flows_from_pcap
from iotmon.inventory import build_inventory
from iotmon.settings import load_settings
from iotmon.simulator import CAMERA_CLOUD, C2_SERVER, simulate

CAM = dict(device="ipcam-03", server=CAMERA_CLOUD, port=443, payload=(1800, 2200))
THERMO = dict(device="thermostat-07", server=C2_SERVER, port=4444)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    d = tmp_path_factory.mktemp("evasion")
    cfg, st = load_config(), load_settings()
    simulate(d / "train.pcap", 24, seed=900)
    tf = flows_from_pcap(str(d / "train.pcap"))
    base = Baseline(learn(tf, build_inventory(tf, cfg), st["detection"]["window_seconds"]))
    off = copy.deepcopy(st)
    off["detection"]["rhythm"]["enabled"] = False

    def attack(name, hours=6, **params):
        sim = EvasionSimulator(cfg, 5)
        label = sim.run_evasion(hours, 24, 1.0, **params)[0]
        sim.write_pcap(d / f"{name}.pcap")
        flows = flows_from_pcap(str(d / f"{name}.pcap"))
        inv = build_inventory(flows, cfg)

        def findings(settings):
            return [f for f in run_detection(flows, inv, base, settings).findings if _matches(f, label)]
        return findings(st), findings(off)

    def clean():
        simulate(d / "clean.pcap", 24, 24, None, 77)
        flows = flows_from_pcap(str(d / "clean.pcap"))
        return run_detection(flows, build_inventory(flows, cfg), base, st).findings
    return {"attack": attack, "clean": clean}


def test_hiding_behind_a_known_server_is_missed_without_and_caught_with_the_rhythm_detector(lab):
    on, off = lab["attack"]("known", interval=300, jitter=0.1, **CAM)
    assert off == []                                                   # the blind spot the experiment exposed
    assert [f.kind for f in on] == ["RHYTHM_ANOMALY"] and on[0].severity == "high"
    assert on[0].evidence["speedup"] > 20 and on[0].peer == CAMERA_CLOUD


def test_rhythm_detector_stays_quiet_on_a_full_clean_day(lab):
    assert [f for f in lab["clean"]() if f.kind == "RHYTHM_ANOMALY"] == []
    # (and no other finding either: the original zero-false-alarm result still holds)
    assert lab["clean"]() == []


def test_heavy_jitter_defeats_the_beacon_timer_but_not_the_new_destination_check(lab):
    on, _ = lab["attack"]("jitter", interval=300, jitter=1.0, **THERMO)
    kinds = {f.kind for f in on}
    assert "NEW_DESTINATION" in kinds and "BEACONING" not in kinds


def test_modest_jitter_is_still_recognised_as_a_beacon(lab):
    on, _ = lab["attack"]("modest", interval=300, jitter=0.25, **THERMO)
    assert "BEACONING" in {f.kind for f in on}


def test_known_blind_spot_small_uploads_inside_normal_noise_are_not_caught(lab):
    """Documented limitation: a 20 KB upload at the normal rhythm stays under the volume limit; 500 KB does not."""
    small, _ = lab["attack"]("small", hours=8, interval=21600, jitter=0.05, **dict(CAM, payload=(20000, 20000)))
    big, _ = lab["attack"]("big", hours=8, interval=21600, jitter=0.05, **dict(CAM, payload=(500000, 500000)))
    assert small == [] and any(f.kind == "VOLUME_ANOMALY" for f in big)
