from iotmon.capture import PacketRecord
from iotmon.flows import ACK, FIN, SYN, build_flows
from iotmon.net import is_internal

A, B = "10.20.0.14", "10.20.0.2"


def rec(ts, src, dst, sp, dp, flags=0, length=100, proto="tcp"):
    return PacketRecord(ts, "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", src, dst, sp, dp, proto, length, flags)


def test_tcp_handshake_becomes_one_bidirectional_flow():
    flows = build_flows([
        rec(0.0, A, B, 40000, 8883, SYN, 60),
        rec(0.1, B, A, 8883, 40000, SYN | ACK, 60),
        rec(0.2, A, B, 40000, 8883, ACK, 60),
        rec(0.3, A, B, 40000, 8883, ACK, 400),
        rec(0.4, B, A, 8883, 40000, ACK, 200),
        rec(0.5, A, B, 40000, 8883, FIN | ACK, 60),
    ])
    assert len(flows) == 1
    f = flows[0]
    assert (f.src_ip, f.dst_ip, f.dst_port) == (A, B, 8883)      # initiator = device
    assert (f.pkts_fwd, f.pkts_rev) == (4, 2)
    assert (f.bytes_fwd, f.bytes_rev) == (580, 260)
    assert f.answered and f.closed


def test_unanswered_syn_retries_are_one_unanswered_flow():
    flows = build_flows([rec(t, A, "10.20.0.9", 50000, 22, SYN, 60) for t in (0, 1, 3)])
    assert len(flows) == 1
    assert flows[0].pkts_fwd == 3 and not flows[0].answered


def test_idle_timeout_splits_conversations():
    flows = build_flows([rec(0, A, B, 1, 2, proto="udp"), rec(500, A, B, 1, 2, proto="udp")], idle_timeout=120)
    assert len(flows) == 2


def test_new_syn_after_close_starts_new_flow_with_same_ports():
    flows = build_flows([
        rec(0, A, B, 1, 2, SYN), rec(1, A, B, 1, 2, FIN | ACK),
        rec(2, A, B, 1, 2, SYN),
    ])
    assert len(flows) == 2


def test_documentation_ranges_count_as_internet():
    assert is_internal("10.20.0.5") and is_internal("192.168.1.1")
    assert not is_internal("203.0.113.50")      # ipaddress.is_private would say True!
    assert not is_internal("8.8.8.8")
