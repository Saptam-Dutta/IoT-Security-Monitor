"""Zeek / IoT-23 conn.log reader."""
from iotmon.zeek import iter_conn_log, pseudo_mac, read_conn_log

FIELDS = ("ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\t"
          "local_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes")


def write(tmp_path, rows, tail_header="tunnel_parents   label   detailed-label", name="conn.log.labeled"):
    p = tmp_path / name
    p.write_text("#separator \\x09\n#fields\t" + FIELDS + "\t" + tail_header + "\n#types\ttime\n" + "\n".join(rows) + "\n#close\n", encoding="utf-8")
    return p


SCAN = "1500000000.5\tCa\t192.168.100.103\t4444\t8.8.8.8\t23\ttcp\t-\t-\t-\t-\tS0\t-\t-\t0\tS\t1\t60\t0\t0\t(empty)   Malicious   PartOfAHorizontalPortScan"
DNS = "1500000001.0\tCb\t192.168.100.103\t5\t1.1.1.1\t53\tudp\tdns\t0.1\t30\t90\tSF\t-\t-\t0\tDd\t1\t58\t1\t118\t(empty)   Benign   -"
V6 = "1500000002.0\tCc\tfe80::1\t5\tff02::1\t53\tudp\t-\t-\t-\t-\tS0\t-\t-\t0\tD\t1\t58\t0\t0\t(empty)   Benign   -"


def test_real_iot23_layout_with_space_joined_label_columns(tmp_path):
    flows = read_conn_log(write(tmp_path, [SCAN, DNS]))
    assert len(flows) == 2
    scan, dns = flows
    assert (scan.src_ip, scan.dst_ip, scan.dst_port, scan.proto) == ("192.168.100.103", "8.8.8.8", 23, "tcp")
    assert scan.label == "Malicious" and scan.detail == "PartOfAHorizontalPortScan"
    assert not scan.answered and scan.pkts_rev == 0
    assert dns.label == "Benign" and dns.answered and dns.bytes_fwd == 58 and dns.bytes_rev == 118
    assert abs(dns.end - dns.start - 0.1) < 1e-6


def test_tab_separated_label_columns_also_work(tmp_path):
    row = SCAN.replace("(empty)   Malicious   PartOfAHorizontalPortScan", "(empty)\tMalicious\tC&C")
    fl = read_conn_log(write(tmp_path, [row], tail_header="tunnel_parents\tlabel\tdetailed-label"))
    assert fl[0].label == "Malicious" and fl[0].detail == "C&C"


def test_unlabelled_conn_log_reads_with_empty_labels(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text("#fields\t" + FIELDS + "\ttunnel_parents\n" + DNS.split("\t(empty)")[0] + "\t(empty)\n", encoding="utf-8")
    fl = read_conn_log(p)
    assert len(fl) == 1 and fl[0].label == ""


def test_ipv6_and_garbage_lines_are_skipped(tmp_path):
    flows = read_conn_log(write(tmp_path, [V6, "garbage line", "", DNS]))
    assert [f.dst_ip for f in flows] == ["1.1.1.1"]


def test_max_flows_and_sorting(tmp_path):
    p = write(tmp_path, [DNS, SCAN])                  # out of time order
    assert [f.start for f in read_conn_log(p)] == sorted(f.start for f in read_conn_log(p))
    assert len(read_conn_log(p, max_flows=1)) == 1


def test_streaming_reader_is_lazy(tmp_path):
    it = iter_conn_log(write(tmp_path, [SCAN, DNS]))
    assert next(it).dst_port == 23


def test_pseudo_mac_is_stable_and_unique():
    assert pseudo_mac("192.168.1.2") == "02:00:c0:a8:01:02"
    assert pseudo_mac("192.168.1.3") != pseudo_mac("192.168.1.2")


def test_icmp_ports_are_zeroed(tmp_path):
    row = "1500000003.0\tCd\t192.168.1.5\t8\t8.8.8.8\t0\ticmp\t-\t0.1\t0\t0\tOTH\t-\t-\t0\t-\t1\t28\t1\t28\t(empty)   Benign   -"
    fl = read_conn_log(write(tmp_path, [row]))
    assert fl[0].src_port == 0 and fl[0].dst_port == 0
