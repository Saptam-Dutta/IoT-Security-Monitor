"""Small network helpers shared by every module."""
import ipaddress
from functools import lru_cache

# We deliberately do NOT use ipaddress.is_private: Python also reports the
# documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as
# "private", but for this project they play the role of *internet* addresses.
_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",   # link-local
        "127.0.0.0/8",      # loopback
        "224.0.0.0/4",      # multicast
        "255.255.255.255/32",
    )
]


@lru_cache(maxsize=500_000)      # real captures repeat the same few thousand addresses millions of times
def is_internal(ip: str) -> bool:
    """True for RFC1918 / link-local / multicast addresses, False for 'internet'."""
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in _INTERNAL_NETS)


def scope(ip: str) -> str:
    return "internal" if is_internal(ip) else "external"


@lru_cache(maxsize=500_000)
def in_subnet(ip: str, subnet: ipaddress.IPv4Network) -> bool:
    return ipaddress.ip_address(ip) in subnet
