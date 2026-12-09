"""Loads the asset register (config/devices.yaml)."""
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "devices.yaml"


@dataclass
class AssetEntry:
    mac: str
    name: str
    type: str
    role: str            # "iot" | "infrastructure"
    ip: str | None = None


@dataclass
class Config:
    iot_subnet: ipaddress.IPv4Network
    gateway: str
    oui_vendors: dict[str, str] = field(default_factory=dict)
    assets: list[AssetEntry] = field(default_factory=list)

    def by_mac(self, mac: str) -> AssetEntry | None:
        mac = mac.lower()
        return next((a for a in self.assets if a.mac.lower() == mac), None)

    def vendor(self, mac: str) -> str:
        return self.oui_vendors.get(mac.lower()[:8], "unknown")


def load_config(path: str | Path | None = None) -> Config:
    raw = yaml.safe_load(Path(path or DEFAULT_CONFIG).read_text())
    net = raw["network"]
    return Config(
        iot_subnet=ipaddress.ip_network(net["iot_subnet"]),
        gateway=net["gateway"],
        oui_vendors={k.lower(): v for k, v in raw.get("oui_vendors", {}).items()},
        assets=[AssetEntry(**d) for d in raw["devices"]],
    )
