"""Smart-office traffic simulator -> real .pcap files.

Why a simulator? You may not have a physical IoT lab. This generates packet
captures that look like what a SPAN/mirror port would see, so the rest of the
pipeline (parser, flows, baselines, detection) is written exactly as it would
be for real captures. Swap in a real pcap later and nothing else changes.

Behaviours simulated (all internet addresses are RFC 5737 documentation
ranges, so nothing here can ever point at a real server):
  thermostat  : MQTT check-in to the BMS every ~15 min, NTP hourly. No internet.
  ip_camera   : RTSP push to NVR every ~2 min, firmware check to vendor cloud / 6 h.
  smart_light : CoAP to the BMS every 30 s, 1 cloud sync per day.
  badge_reader: heartbeat every 5 min, door events (busy 08-18h, quiet at night).
Extra device types used by config/devices_fleet.yaml (20 devices):
  env_sensor  : MQTT to the BMS every minute.       smart_plug : MQTT to its vendor cloud every minute.
  printer     : SNMP trap every 10 min, daily firmware check.   smart_lock : heartbeat + cloud sync.
  display     : pulls content from a CDN every 10 min (large downloads, a good false-alarm stress test).
Optional attacks (--attack-at HOURS, --attacks a,b,c). Default is "beacon":
  beacon      : thermostat-07 beacons to a C2 server every ~5 min and probes
                internal hosts (SSH/SMB/RDP).
  beacon_slow : smartlight-11 beacons every ~10 min with +/-40% jitter (harder).
  exfil       : ipcam-03 uploads ~8 MB to a brand-new external server.
  rogue       : an unregistered device (10.20.0.99) appears and scans the NVR.
  inbound     : an internet host tries to Telnet into thermostat-08.
Fleet attacks (need config/devices_fleet.yaml):
  mirai       : smartplug-21 is logged into over Telnet with default credentials, scans the internet for more
                victims on ports 23/2323, then calls a C2 server.
  camera_rce  : ipcam-04's web interface is exploited from the internet and the camera streams video out.
  printer_pivot: printer-02 scans internal servers and devices (SMB / RDP / SSH).
  ddos_bot    : smartlock-41 floods an external victim with hundreds of short connections.
Every attack run also writes a .labels.json ground-truth file for evaluation.
"""
import calendar
import json
import random
import struct
from dataclasses import dataclass
from pathlib import Path

from scapy.all import IP, TCP, UDP, Ether, Raw

from .config import Config, load_config

EPOCH0 = calendar.timegm((2026, 10, 5, 0, 0, 0))   # simulated "day 0, 00:00 UTC"

# Fake internet (RFC 5737 documentation ranges)
CAMERA_CLOUD = "198.51.100.20"
LIGHT_CLOUD = "192.0.2.77"
C2_SERVER = "203.0.113.50"
C2_PORT = 4444
EXFIL_SERVER = "198.51.100.99"
INBOUND_SOURCE = "203.0.113.77"
SLOW_C2, SLOW_C2_PORT = "203.0.113.60", 8443
ROGUE_IP, ROGUE_MAC = "10.20.0.99", "de:ad:be:ef:00:99"

ATTACKS = ("beacon", "beacon_slow", "exfil", "rogue", "inbound")
FLEET_ATTACKS = ("mirai", "camera_rce", "printer_pivot", "ddos_bot")        # need config/devices_fleet.yaml
ALL_ATTACKS = ATTACKS + FLEET_ATTACKS
ATTACK_OFFSET_HOURS = {"beacon": 0.0, "beacon_slow": 0.25, "exfil": 0.5, "rogue": 1.0, "inbound": 1.5,
                       "mirai": 2.0, "camera_rce": 2.25, "printer_pivot": 2.5, "ddos_bot": 3.0}

# More fake internet endpoints for the fleet (RFC 5737 documentation ranges again)
PLUG_CLOUD, PRINTER_CLOUD, LOCK_CLOUD, SIGNAGE_CDN = "192.0.2.88", "192.0.2.90", "192.0.2.99", "198.51.100.55"
MIRAI_SCANNER, MIRAI_C2, MIRAI_C2_PORT = "203.0.113.150", "203.0.113.151", 48101
RCE_ATTACKER = "198.51.100.150"
DDOS_VICTIM = "198.51.100.200"

SYN, SYNACK, ACK, PSHACK, FINACK, RST = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04


@dataclass
class Host:
    name: str
    ip: str
    mac: str


class Simulator:
    def __init__(self, cfg: Config, seed: int = 42):
        self.cfg = cfg
        self.rng = random.Random(seed)
        self.pkts: list[tuple[float, bytes]] = []
        self.hosts = {a.name: Host(a.name, a.ip, a.mac) for a in cfg.assets if a.ip}
        gw = self.hosts["gateway-01"]
        # Packets to/from the internet carry the gateway's MAC at layer 2.
        self.gateway_mac = gw.mac

    def external(self, ip: str) -> Host:
        return Host("internet", ip, self.gateway_mac)

    # ---- packet builders -------------------------------------------------
    def _emit(self, ts, src: Host, dst: Host, l4):
        pkt = Ether(src=src.mac, dst=dst.mac) / IP(src=src.ip, dst=dst.ip, ttl=64) / l4
        self.pkts.append((ts, bytes(pkt)))

    def _port(self):
        return self.rng.randint(32768, 60999)

    def tcp_session(self, t, a: Host, b: Host, dport, out_bytes, in_bytes, rtt=0.004, mss=1400):
        """a connects to b:dport, sends out_bytes, receives in_bytes, closes."""
        sp = self._port()
        sa, sb = self.rng.randint(1, 2**31), self.rng.randint(1, 2**31)

        def seg(ts, src, dst, sport, dport_, flags, n=0, seq=0, ack=0):
            l4 = TCP(sport=sport, dport=dport_, flags=flags, seq=seq, ack=ack)
            if n:
                l4 = l4 / Raw(load=b"\x00" * n)
            self._emit(ts, src, dst, l4)

        seg(t, a, b, sp, dport, SYN, seq=sa)
        seg(t + rtt, b, a, dport, sp, SYNACK, seq=sb, ack=sa + 1)
        seg(t + 2 * rtt, a, b, sp, dport, ACK, seq=sa + 1, ack=sb + 1)
        ts, seq_a, seq_b = t + 3 * rtt, sa + 1, sb + 1
        for payload, src, dst, s_p, d_p in ((out_bytes, a, b, sp, dport), (in_bytes, b, a, dport, sp)):
            left = payload
            while left > 0:
                n = min(mss, left)
                if src is a:
                    seg(ts, src, dst, s_p, d_p, PSHACK, n, seq_a, seq_b)
                    seq_a += n
                else:
                    seg(ts, src, dst, s_p, d_p, PSHACK, n, seq_b, seq_a)
                    seq_b += n
                left -= n
                ts += 0.001
        seg(ts + rtt, a, b, sp, dport, FINACK, seq=seq_a, ack=seq_b)
        seg(ts + 2 * rtt, b, a, dport, sp, FINACK, seq=seq_b, ack=seq_a + 1)
        seg(ts + 3 * rtt, a, b, sp, dport, ACK, seq=seq_a + 1, ack=seq_b + 1)

    def tcp_syn_only(self, t, a: Host, b: Host, dport, retries=2):
        """Connection attempt nobody answers (closed port / filtered host)."""
        sp, seq = self._port(), self.rng.randint(1, 2**31)
        for i in range(retries + 1):
            self._emit(t + (0, 1, 3)[i], a, b, TCP(sport=sp, dport=dport, flags=SYN, seq=seq))

    def udp_exchange(self, t, a: Host, b: Host, dport, out_bytes, in_bytes, rtt=0.003):
        sp = self._port()
        self._emit(t, a, b, UDP(sport=sp, dport=dport) / Raw(load=b"\x00" * out_bytes))
        if in_bytes:
            self._emit(t + rtt, b, a, UDP(sport=dport, dport=sp) / Raw(load=b"\x00" * in_bytes))

    # ---- device behaviours -----------------------------------------------
    def _periodic(self, start, end, period, jitter):
        t = start + self.rng.uniform(0, period)
        while t < end:
            yield t
            t += period + self.rng.uniform(-jitter, jitter)

    def thermostat(self, host, start, end):
        bms, gw = self.hosts["bms-controller"], self.hosts["gateway-01"]
        for t in self._periodic(start, end, 900, 20):
            self.tcp_session(t, host, bms, 8883, self.rng.randint(300, 450), self.rng.randint(150, 250))
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    def ip_camera(self, host, start, end):
        nvr, gw = self.hosts["nvr-01"], self.hosts["gateway-01"]
        cloud = self.external(CAMERA_CLOUD)
        for t in self._periodic(start, end, 120, 3):
            self.tcp_session(t, host, nvr, 554, self.rng.randint(10000, 14000), 300)
        for t in self._periodic(start, end, 6 * 3600, 120):
            self.tcp_session(t, host, cloud, 443, 2000, 6000)
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    def smart_light(self, host, start, end):
        bms = self.hosts["bms-controller"]
        cloud = self.external(LIGHT_CLOUD)
        for t in self._periodic(start, end, 30, 1):
            self.udp_exchange(t, host, bms, 5683, 60, 80)
        for t in self._periodic(start, end, 86400, 600):
            self.tcp_session(t, host, cloud, 443, 800, 1500)

    def badge_reader(self, host, start, end):
        srv = self.hosts["access-server"]
        for t in self._periodic(start, end, 300, 2):
            self.udp_exchange(t, host, srv, 9000, 48, 24)
        t = start
        while True:
            hour = (t % 86400) // 3600
            rate_per_hour = 25 if 8 <= hour < 18 else 1
            t += self.rng.expovariate(rate_per_hour / 3600)
            if t >= end:
                break
            self.tcp_session(t, host, srv, 443, self.rng.randint(700, 1100), self.rng.randint(300, 500))

    # ---- fleet device types ------------------------------------------------
    def env_sensor(self, host, start, end):
        bms, gw = self.hosts["bms-controller"], self.hosts["gateway-01"]
        for t in self._periodic(start, end, 60, 2):
            self.tcp_session(t, host, bms, 8883, self.rng.randint(80, 140), self.rng.randint(40, 70))
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    def smart_plug(self, host, start, end):
        cloud, gw = self.external(PLUG_CLOUD), self.hosts["gateway-01"]
        for t in self._periodic(start, end, 60, 2):
            self.tcp_session(t, host, cloud, 8883, self.rng.randint(180, 260), self.rng.randint(90, 130))
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    def printer(self, host, start, end):
        bms, gw = self.hosts["bms-controller"], self.hosts["gateway-01"]
        cloud = self.external(PRINTER_CLOUD)
        for t in self._periodic(start, end, 600, 10):
            self.udp_exchange(t, host, bms, 162, 120, 0)
        for t in self._periodic(start, end, 86400, 600):
            self.tcp_session(t, host, cloud, 443, 900, 4000)
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    def smart_lock(self, host, start, end):
        srv, cloud = self.hosts["access-server"], self.external(LOCK_CLOUD)
        for t in self._periodic(start, end, 120, 3):
            self.udp_exchange(t, host, srv, 9000, 40, 24)
        for t in self._periodic(start, end, 900, 20):
            self.tcp_session(t, host, cloud, 443, self.rng.randint(300, 500), self.rng.randint(200, 300))

    def display(self, host, start, end):
        cdn, gw = self.external(SIGNAGE_CDN), self.hosts["gateway-01"]
        for t in self._periodic(start, end, 600, 15):
            self.tcp_session(t, host, cdn, 443, self.rng.randint(500, 700), self.rng.randint(250_000, 350_000))
        for t in self._periodic(start, end, 3600, 30):
            self.udp_exchange(t, host, gw, 123, 76, 76)

    # ---- fleet attacks -----------------------------------------------------
    def mirai(self, host, start, end):
        """Default-password Telnet login from the internet, internet-wide scanning, then a C2 channel."""
        scanner, c2 = self.external(MIRAI_SCANNER), self.external(MIRAI_C2)
        t = start
        for _ in range(3):                                           # logins that SUCCEED (the device answers)
            if t < end:
                self.tcp_session(t, scanner, host, 23, self.rng.randint(40, 90), self.rng.randint(60, 200))
            t += 20
        targets = []
        t = start + 120
        for _ in range(60):                                          # worm-style scan, one probe every ~10 s
            if t >= end:
                break
            ip = f"203.0.113.{self.rng.randint(1, 120)}"
            targets.append(ip)
            self.tcp_syn_only(t, host, self.external(ip), self.rng.choice((23, 2323)), retries=0)
            t += 10 + self.rng.uniform(-2, 2)
        t = start + 900
        while t < end:                                               # then phones home every ~2 min
            self.tcp_session(t, host, c2, MIRAI_C2_PORT, self.rng.randint(60, 100), self.rng.randint(20, 60))
            t += 120 + self.rng.uniform(-8, 8)
        return {"scanner": MIRAI_SCANNER, "c2_ip": MIRAI_C2, "c2_port": MIRAI_C2_PORT, "start": start,
                "peers": [MIRAI_SCANNER, MIRAI_C2] + sorted(set(targets))}

    def camera_rce(self, host, start, end):
        """Exploit of an outdated web interface, then the camera streams video to the attacker."""
        atk = self.external(RCE_ATTACKER)
        self.tcp_session(start, atk, host, 8080, 1500, 4000)         # exploit request, the camera ANSWERS
        t = start + 120
        for _ in range(4):
            if t < end:
                self.tcp_session(t, host, atk, 8554, 3_000_000, 2000)
            t += 300
        return {"attacker": RCE_ATTACKER, "start": start, "peers": [RCE_ATTACKER]}

    def printer_pivot(self, host, start, end):
        """Compromised printer sweeps internal servers and devices looking for SMB / RDP / SSH."""
        t = start
        for dst, port in (("bms-controller", 445), ("nvr-01", 445), ("access-server", 445), ("access-server", 3389),
                          ("thermostat-07", 22), ("ipcam-03", 22), ("smartlight-11", 22), ("badge-reader-02", 22)):
            if t < end:
                self.tcp_syn_only(t, host, self.hosts[dst], port)
            t += 3
        return {"start": start, "peers": ["10.20.0.2", "10.20.0.5", "10.20.0.9"]}

    def ddos_bot(self, host, start, end, seconds=900):
        """Flood of short connections to one external victim."""
        victim = self.external(DDOS_VICTIM)
        t = start
        while t < min(end, start + seconds):
            self.tcp_session(t, host, victim, 80, 60, 0)
            t += 0.6 + self.rng.uniform(0, 0.4)
        return {"victim": DDOS_VICTIM, "start": start, "peers": [DDOS_VICTIM]}

    # ---- attack ----------------------------------------------------------
    def compromise_thermostat(self, host, start, end):
        """C2 beaconing every ~300 s (+/-15 s jitter) and an internal probe."""
        c2 = self.external(C2_SERVER)
        t = start
        while t < end:
            self.tcp_session(t, host, c2, C2_PORT, self.rng.randint(120, 180), self.rng.randint(40, 100))
            t += 300 + self.rng.uniform(-15, 15)
        probe_t = start + 1800
        if probe_t < end:
            for dst, port in (("access-server", 22), ("access-server", 445),
                              ("access-server", 3389), ("nvr-01", 22)):
                self.tcp_syn_only(probe_t, host, self.hosts[dst], port)
                probe_t += 2
        return {"c2_ip": C2_SERVER, "c2_port": C2_PORT, "interval_s": 300, "jitter_s": 15,
                "start": start, "probe_start": start + 1800,
                "peers": [C2_SERVER, "10.20.0.9", "10.20.0.5"]}

    def beacon_slow(self, host, start, end):
        """Low-and-slow C2: every ~10 min with +/-40% jitter, to dodge simple timers."""
        c2 = self.external(SLOW_C2)
        t = start
        while t < end:
            self.tcp_session(t, host, c2, SLOW_C2_PORT, self.rng.randint(120, 180), self.rng.randint(40, 100))
            t += 600 + self.rng.uniform(-240, 240)
        return {"c2_ip": SLOW_C2, "c2_port": SLOW_C2_PORT, "interval_s": 600, "jitter_s": 240,
                "start": start, "peers": [SLOW_C2]}

    def exfil(self, host, start, end, sessions=4, size=2_000_000, gap=300):
        """Data theft: a few huge uploads to a server this device never used."""
        dst = self.external(EXFIL_SERVER)
        t = start
        for _ in range(sessions):
            if t >= end:
                break
            self.tcp_session(t, host, dst, 443, size, 2000)
            t += gap
        return {"dest_ip": EXFIL_SERVER, "bytes": sessions * size, "start": start, "peers": [EXFIL_SERVER]}

    def rogue_device(self, start, end):
        """An unregistered device plugs in, asks DNS and scans the NVR."""
        rogue = Host("rogue", ROGUE_IP, ROGUE_MAC)
        gw, nvr = self.hosts["gateway-01"], self.hosts["nvr-01"]
        for t in self._periodic(start, end, 300, 5):
            self.udp_exchange(t, rogue, gw, 53, 60, 120)
        t = start + 60
        for port in (22, 80, 443, 554):
            if t < end:
                self.tcp_syn_only(t, rogue, nvr, port)
            t += 1
        return {"mac": ROGUE_MAC, "start": start, "peers": []}

    def inbound_attempts(self, victim, start, end, attempts=6):
        """An internet host keeps trying to Telnet into a thermostat."""
        src = self.external(INBOUND_SOURCE)
        t = start
        for _ in range(attempts):
            if t < end:
                self.tcp_syn_only(t, src, victim, 23)
            t += 60
        return {"src_ip": INBOUND_SOURCE, "port": 23, "start": start, "peers": [INBOUND_SOURCE]}

    # ---- orchestration -----------------------------------------------------
    def run(self, hours: float, start_hour: float = 0, attack_at: float | None = None,
            attacks: list[str] | None = None):
        start = EPOCH0 + start_hour * 3600
        end = start + hours * 3600
        behaviours = {"thermostat": self.thermostat, "ip_camera": self.ip_camera,
                      "smart_light": self.smart_light, "badge_reader": self.badge_reader,
                      "env_sensor": self.env_sensor, "smart_plug": self.smart_plug, "printer": self.printer,
                      "smart_lock": self.smart_lock, "display": self.display}
        labels = []
        for asset in self.cfg.assets:
            if asset.role == "iot":
                behaviours[asset.type](self.hosts[asset.name], start, end)
        if attack_at is not None:
            for name in (attacks or ["beacon"]):
                if name not in ALL_ATTACKS:
                    raise ValueError(f"unknown attack {name!r}; choose from {', '.join(ALL_ATTACKS)}")
                fleet_target = {"mirai": "smartplug-21", "camera_rce": "ipcam-04", "printer_pivot": "printer-02",
                                "ddos_bot": "smartlock-41"}.get(name)
                if fleet_target and fleet_target not in self.hosts:
                    raise ValueError(f"attack {name!r} needs the device {fleet_target!r}: "
                                     f"use  --config config/devices_fleet.yaml")
                t = start + (attack_at + ATTACK_OFFSET_HOURS[name]) * 3600
                if name == "beacon":
                    info = self.compromise_thermostat(self.hosts["thermostat-07"], t, end)
                    labels.append({"device": "thermostat-07", "attack": "c2_beacon_and_probe", **info})
                elif name == "beacon_slow":
                    info = self.beacon_slow(self.hosts["smartlight-11"], t, end)
                    labels.append({"device": "smartlight-11", "attack": "c2_beacon_slow", **info})
                elif name == "exfil":
                    info = self.exfil(self.hosts["ipcam-03"], t, end)
                    labels.append({"device": "ipcam-03", "attack": "data_exfiltration", **info})
                elif name == "rogue":
                    info = self.rogue_device(t, end)
                    labels.append({"device": f"unknown-{ROGUE_IP}", "attack": "rogue_device", **info})
                elif name == "inbound":
                    info = self.inbound_attempts(self.hosts["thermostat-08"], t, end)
                    labels.append({"device": "thermostat-08", "attack": "inbound_attempts", **info})
                elif name == "mirai":
                    labels.append({"device": "smartplug-21", "attack": "mirai_infection",
                                   **self.mirai(self.hosts["smartplug-21"], t, end)})
                elif name == "camera_rce":
                    labels.append({"device": "ipcam-04", "attack": "camera_rce_and_video_exfil",
                                   **self.camera_rce(self.hosts["ipcam-04"], t, end)})
                elif name == "printer_pivot":
                    labels.append({"device": "printer-02", "attack": "printer_internal_scan",
                                   **self.printer_pivot(self.hosts["printer-02"], t, end)})
                elif name == "ddos_bot":
                    labels.append({"device": "smartlock-41", "attack": "ddos_participation",
                                   **self.ddos_bot(self.hosts["smartlock-41"], t, end)})
        self.pkts.sort(key=lambda p: p[0])
        return labels

    def write_pcap(self, path: str | Path):
        """Minimal classic-pcap writer (little-endian, Ethernet, microseconds)."""
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, data in self.pkts:
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1_000_000), len(data), len(data)))
                f.write(data)


def simulate(out: str | Path, hours: float, start_hour: float = 0, attack_at: float | None = None,
             seed: int = 42, config_path=None, attacks: list[str] | None = None) -> dict:
    sim = Simulator(load_config(config_path), seed)
    labels = sim.run(hours, start_hour, attack_at, attacks)
    out = Path(out)
    sim.write_pcap(out)
    if labels:   # ground truth, so we can later MEASURE detection quality
        out.with_suffix(".labels.json").write_text(json.dumps(labels, indent=2))
    return {"packets": len(sim.pkts), "path": str(out), "labels": labels}
