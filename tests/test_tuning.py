"""Tuning for real internet traffic: generalised destination matching, scan ratio, rhythm floor, honest scoring."""
from iotmon.baseline import Baseline, prefix16
from iotmon.iot23 import _merge, apply_profile, overall


def _data(peers, port=443, proto="tcp"):
    dests = [{"direction": "out", "peer": p, "port": port, "proto": proto, "scope": "external", "flows": 3,
              "answered_ratio": 1.0, "devices_seen": 1} for p in peers]
    return {"types": {"t": {"devices": ["d"], "destinations": dests}}}


def test_prefix16():
    assert prefix16("52.216.100.131") == "52.216"


def test_exact_matching_is_the_default():
    b = Baseline(_data(["52.216.1.1"]))
    assert not b.knows_destination("t", "out", "52.216.9.9", 443, "tcp")


def test_same_slash16_on_same_service_is_known_when_generalised():
    b = Baseline(_data(["52.216.1.1"]), generalize=True)
    assert b.knows_destination("t", "out", "52.216.9.9", 443, "tcp")
    assert not b.knows_destination("t", "out", "52.217.9.9", 443, "tcp")      # other block
    assert not b.knows_destination("t", "out", "52.216.9.9", 23, "tcp")       # other service


def test_fanout_service_accepts_any_new_server_but_not_other_ports():
    b = Baseline(_data([f"{i}.1.1.1" for i in range(10, 16)], port=123, proto="udp"), generalize=True)
    assert b.knows_destination("t", "out", "99.9.9.9", 123, "udp")
    assert not b.knows_destination("t", "out", "99.9.9.9", 23, "tcp")
    assert not b.knows_destination("t", "out", "99.9.9.9", 123, "udp", exact=True)   # beacon detector stays strict


def test_original_profile_changes_nothing_and_tuned_adds_settings():
    cmap = {"tuned_settings": {"detection": {"scan": {"min_unanswered_ratio": 0.3}}}}
    base = {"detection": {"scan": {"min_external_peers": 8}}}
    s0, g0 = apply_profile(base, cmap, "original")
    s1, g1 = apply_profile(base, cmap, "tuned")
    assert s0 == base and not g0 and g1
    assert s1["detection"]["scan"] == {"min_external_peers": 8, "min_unanswered_ratio": 0.3}


def test_merge_does_not_mutate():
    a = {"x": {"y": 1}}
    assert _merge(a, {"x": {"z": 2}}) == {"x": {"y": 1, "z": 2}} and a == {"x": {"y": 1}}


def test_overall_excludes_captures_without_attack_flows():
    r = lambda n, ev, flagged: {"capture": n, "truth": "malicious", "evaluable": ev, "device_flagged": flagged,
                                "tp": 5 if ev else 0, "fp": 0, "fn": 0}
    o = overall([r("a", True, True), r("b", False, True)])
    assert o["malicious_captures"] == 1 and o["malicious_detected"] == 1 and o["not_evaluable"] == ["b"]


def test_vr10_ignores_a_busy_cloud_client_but_still_fires_on_a_real_scan():
    from test_vuln import fl, run, DEV
    scan = [fl(DEV, f"198.51.{i // 200}.{i % 200 + 1}", 80, answered=False, t=i) for i in range(40)]
    assert "VR-10" in run(scan)
    busy = [fl(DEV, f"198.51.{i // 200}.{i % 200 + 1}", 80, answered=(i % 5 != 0 or i < 20), t=i) for i in range(200)]
    # 40 of 200 connections to 200 different hosts got no reply (20%): normal for a cloud client
    assert "VR-10" not in run(busy)
    mixed = scan + [fl(DEV, "198.51.100.200", 443, t=i) for i in range(500)]        # lots of normal HTTPS must not hide a scan
    assert "VR-10" in run(mixed)
