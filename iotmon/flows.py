"""Packets -> bidirectional flows (the unit every later stage reasons about).

A flow is one conversation: same protocol + same two endpoints (IP:port).
We record who STARTED it (initiator), how much each side sent, and whether the
other side ever answered. "Initiated by the device, never answered" is exactly
what a blocked C2 callback or an internal port probe looks like.
"""
from dataclasses import asdict, dataclass
from typing import Iterable, Iterator

from .capture import PacketRecord, read_pcap

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


@dataclass
class Flow:
    start: float
    end: float
    proto: str
    src_ip: str          # initiator
    src_port: int
    dst_ip: str          # responder (the service being contacted)
    dst_port: int
    src_mac: str
    dst_mac: str
    pkts_fwd: int = 0    # initiator -> responder
    pkts_rev: int = 0    # responder -> initiator
    bytes_fwd: int = 0
    bytes_rev: int = 0
    closed: bool = False
    label: str = ""      # ground truth, only for labelled datasets (IoT-23): "Benign" | "Malicious"
    detail: str = ""     # detailed label, e.g. "C&C", "PartOfAHorizontalPortScan"

    @property
    def answered(self) -> bool:
        """Did the responder ever send anything back?"""
        return self.pkts_rev > 0

    @property
    def duration(self) -> float:
        return self.end - self.start

    def as_dict(self) -> dict:
        d = asdict(self)
        d.update(answered=self.answered, duration=round(self.duration, 3))
        if not self.label:                 # keep the CSV export identical for unlabelled traffic
            d.pop("label"), d.pop("detail")
        return d


def _key(r: PacketRecord):
    a, b = (r.src_ip, r.src_port), (r.dst_ip, r.dst_port)
    return (r.proto,) + ((a, b) if a <= b else (b, a))


class FlowTable:
    """Incrementally assembles flows. Feed packets in time order, then flush()."""

    def __init__(self, idle_timeout: float = 120.0):
        self.idle_timeout = idle_timeout
        self.active: dict[tuple, Flow] = {}
        self.done: list[Flow] = []

    def add(self, r: PacketRecord) -> None:
        key = _key(r)
        flow = self.active.get(key)
        is_new_syn = r.proto == "tcp" and (r.tcp_flags & SYN) and not (r.tcp_flags & ACK)
        if flow and (r.ts - flow.end > self.idle_timeout or (flow.closed and is_new_syn)):
            self.done.append(self.active.pop(key))   # old conversation is over
            flow = None
        if flow is None:
            flow = Flow(r.ts, r.ts, r.proto, r.src_ip, r.src_port, r.dst_ip, r.dst_port,
                        r.src_mac, r.dst_mac)
            self.active[key] = flow
        forward = (r.src_ip, r.src_port) == (flow.src_ip, flow.src_port)
        if forward:
            flow.pkts_fwd += 1
            flow.bytes_fwd += r.length
        else:
            flow.pkts_rev += 1
            flow.bytes_rev += r.length
        flow.end = r.ts
        if r.proto == "tcp" and r.tcp_flags & (FIN | RST):
            flow.closed = True

    def flush(self) -> list[Flow]:
        self.done.extend(self.active.values())
        self.active.clear()
        return sorted(self.done, key=lambda f: f.start)


def build_flows(records: Iterable[PacketRecord], idle_timeout: float = 120.0) -> list[Flow]:
    table = FlowTable(idle_timeout)
    for r in records:
        table.add(r)
    return table.flush()


def flows_from_pcap(path: str, idle_timeout: float = 120.0) -> list[Flow]:
    return build_flows(read_pcap(path), idle_timeout)


def iter_csv_rows(flows: Iterable[Flow]) -> Iterator[dict]:
    for f in flows:
        yield f.as_dict()
