"""Write a tiny SYNTHETIC dataset in the exact IoT-23 file format (Zeek conn.log.labeled).

Purpose: lets you test the IoT-23 pipeline end to end (and run the unit tests) BEFORE you download the real files.
It is NOT real data and must never be reported as results.  Use:

    python tools/make_zeek_sample.py data/iot23_sample
    python -m iotmon iot23 data/iot23_sample

Creates three captures:
    SAMPLE-Benign-1   a smart speaker doing normal things (DNS, NTP, a few cloud servers)
    SAMPLE-Mirai-1    a device that behaves normally, then is infected: Telnet scanning + a C&C beacon
    SAMPLE-Telnet-1   a device that is attacked over Telnet (exposed service) but not otherwise misbehaving
"""
import random
import sys
from pathlib import Path

HEADER = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n"
          "#open\t2019-01-01-00-00-00\n"
          "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\t"
          "conn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\t"
          "tunnel_parents   label   detailed-label\n"
          "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\n")


def row(ts, src, sp, dst, dp, proto, dur, ob, rb, state, label="Benign", detail="-", op=1, rp=None):
    rp = (1 if rb else 0) if rp is None else rp
    return (f"{ts:.6f}\tC{random.getrandbits(40):x}\t{src}\t{sp}\t{dst}\t{dp}\t{proto}\t-\t{dur:.6f}\t{ob}\t{rb}\t{state}\t-\t-\t0\t"
            f"{'ShADadFf' if rp else 'S'}\t{op}\t{ob + 40}\t{rp}\t{rb + 40 if rp else 0}\t(empty)   {label}   {detail}")


def normal_traffic(rng, dev, t0, hours, lan_dns="192.168.1.1"):
    rows, t = [], t0
    cloud = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
    while t < t0 + hours * 3600:
        rows.append(row(t, dev, rng.randint(40000, 60000), lan_dns, 53, "udp", 0.02, 40, 120, "SF"))
        rows.append(row(t + 1, dev, rng.randint(40000, 60000), rng.choice(cloud), 443, "tcp", 2.0, rng.randint(300, 600), rng.randint(900, 1800), "SF", op=6, rp=6))
        t += rng.uniform(55, 65)
    t = t0
    while t < t0 + hours * 3600:
        rows.append(row(t, dev, 123, "198.51.100.200", 123, "udp", 0.05, 48, 48, "SF"))
        t += 1024
    return rows


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    rows.sort(key=lambda r: float(r.split("\t", 1)[0]))
    path.write_text(HEADER + "\n".join(rows) + "\n#close\t2019-01-02-00-00-00\n", encoding="utf-8")


def make(out):
    out = Path(out)
    rng = random.Random(7)
    t0 = 1_546_300_800.0                                  # 2019-01-01 00:00:00 UTC
    # --- benign speaker
    write(out / "SAMPLE-Benign-1" / "bro" / "conn.log.labeled", normal_traffic(rng, "192.168.1.50", t0, 8))
    # --- infected device: normal for the first 4 h, then Telnet scan + C&C beacon
    dev = "192.168.1.60"
    rows = normal_traffic(rng, dev, t0, 8)
    ts = t0 + 4 * 3600
    for i in range(400):                                  # horizontal telnet scan of documentation-range "internet" hosts
        dst = f"203.0.113.{1 + i % 250}" if i < 250 else f"192.0.2.{1 + (i - 250) % 150}"
        rows.append(row(ts + i * 2.5, dev, rng.randint(1025, 65000), dst, rng.choice([23, 2323]), "tcp", 0.0, 0, 0, "S0",
                        "Malicious", "PartOfAHorizontalPortScan", op=1, rp=0))
    t = ts + 30
    while t < t0 + 8 * 3600:                              # C&C heartbeat every ~60 s
        rows.append(row(t, dev, rng.randint(40000, 60000), "198.51.100.77", 48101, "tcp", 0.4, 120, 60, "SF",
                        "Malicious", "C&C", op=3, rp=2))
        t += rng.uniform(58, 62)
    write(out / "SAMPLE-Mirai-1" / "bro" / "conn.log.labeled", rows)
    # --- telnet-exposed device: ordinary traffic plus inbound Telnet that the device answers
    dev = "192.168.1.70"
    rows = normal_traffic(rng, dev, t0, 8)
    for i in range(12):
        rows.append(row(t0 + 5 * 3600 + i * 400, f"203.0.113.{200 + i}", rng.randint(1025, 65000), dev, 23, "tcp", 3.0, 60, 90, "SF",
                        "Malicious", "Attack", op=4, rp=4))
    write(out / "SAMPLE-Telnet-1" / "bro" / "conn.log.labeled", rows)
    return out


if __name__ == "__main__":
    dest = make(sys.argv[1] if len(sys.argv) > 1 else "data/iot23_sample")
    print(f"wrote sample captures under {dest}  (synthetic, IoT-23 format; NOT real data)")
