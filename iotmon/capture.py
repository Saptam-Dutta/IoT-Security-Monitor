"""Packet capture + parsing: the "eyes" of the system.

read_pcap()    : offline analysis of a .pcap (what we use for development/tests)
live_capture() : sniff a real interface (needs root + a mirror/SPAN port) and
                 save to a .pcap, so the same pipeline can run on real traffic.
"""
from typing import Iterator, NamedTuple

from scapy.all import IP, TCP, UDP, Ether, PcapReader, PcapWriter, sniff

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


class PacketRecord(NamedTuple):
    """The only fields later stages need; everything else is thrown away."""
    ts: float
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    tcp_flags: int      # 0 for non-TCP


def parse_packet(pkt) -> PacketRecord | None:
    """Reduce a scapy packet to a PacketRecord. Non-IPv4 (ARP, IPv6...) -> None."""
    if IP not in pkt or Ether not in pkt:
        return None
    ip, eth = pkt[IP], pkt[Ether]
    sport = dport = flags = 0
    if TCP in pkt:
        sport, dport, flags = pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    return PacketRecord(float(pkt.time), eth.src, eth.dst, ip.src, ip.dst, sport, dport,
                        PROTO_NAMES.get(ip.proto, str(ip.proto)), len(pkt), flags)


def read_pcap(path: str) -> Iterator[PacketRecord]:
    """Stream records from a pcap without loading the whole file in memory."""
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            rec = parse_packet(pkt)
            if rec is not None:
                yield rec


def live_capture(iface: str, out_path: str, duration: int = 60, bpf: str = "ip") -> int:
    """Sniff `iface` for `duration` seconds and write a pcap. Requires root."""
    writer = PcapWriter(str(out_path), append=False, sync=True)
    count = 0

    def _write(pkt):
        nonlocal count
        writer.write(pkt)
        count += 1

    sniff(iface=iface, filter=bpf, prn=_write, store=False, timeout=duration)
    writer.close()
    return count
