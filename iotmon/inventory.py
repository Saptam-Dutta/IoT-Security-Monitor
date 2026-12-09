"""Device inventory: discover every device on the IoT subnet and say what it is.

Discovery is passive: any in-subnet IP seen in traffic is a device. We attach
identity from the asset register (by MAC). A device that is NOT in the register
is "unmanaged" - itself a security finding (rogue device / shadow IoT).
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from .config import Config
from .flows import Flow
from .net import in_subnet, is_internal


@dataclass
class Device:
    ip: str
    mac: str
    name: str
    type: str
    role: str                     # iot | infrastructure | unknown
    vendor: str
    managed: bool
    first_seen: float
    last_seen: float
    flows_out: int = 0
    flows_in: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    external_peers: set[str] = field(default_factory=set)

    @property
    def monitored(self) -> bool:
        return self.role in ("iot", "unknown")

    def first_seen_iso(self) -> str:
        return datetime.fromtimestamp(self.first_seen, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def build_inventory(flows: Iterable[Flow], cfg: Config) -> dict[str, Device]:
    inv: dict[str, Device] = {}

    def touch(ip: str, mac: str, f: Flow) -> Device:
        dev = inv.get(ip)
        if dev is None:
            asset = cfg.by_mac(mac)
            dev = Device(
                ip=ip, mac=mac,
                name=asset.name if asset else f"unknown-{ip}",
                type=asset.type if asset else "unknown",
                role=asset.role if asset else "unknown",
                vendor=cfg.vendor(mac),
                managed=asset is not None,
                first_seen=f.start, last_seen=f.end,
            )
            inv[ip] = dev
        dev.first_seen = min(dev.first_seen, f.start)
        dev.last_seen = max(dev.last_seen, f.end)
        return dev

    for f in flows:
        # The MAC of an in-subnet IP is always the L2 address on its own side of the frame.
        if in_subnet(f.src_ip, cfg.iot_subnet):
            s = touch(f.src_ip, f.src_mac, f)
            s.flows_out += 1
            s.bytes_sent += f.bytes_fwd
            s.bytes_recv += f.bytes_rev
            if not is_internal(f.dst_ip):
                s.external_peers.add(f.dst_ip)
        if in_subnet(f.dst_ip, cfg.iot_subnet):
            d = touch(f.dst_ip, f.dst_mac, f)
            d.flows_in += 1
            d.bytes_sent += f.bytes_rev
            d.bytes_recv += f.bytes_fwd
            if not is_internal(f.src_ip):
                d.external_peers.add(f.src_ip)
    return inv
