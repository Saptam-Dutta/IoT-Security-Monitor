"""Reader for Zeek `conn.log` files, including the IoT-23 `conn.log.labeled` variant.

Why this exists: the monitor was built on packet captures, but the public IoT-23 dataset ships its
traffic as Zeek connection logs (one line per conversation) with a ground-truth label on every line.
This module turns those lines into the SAME `Flow` objects the rest of the system already uses, so
the baselines, detectors, risk scores and dashboard work unchanged on REAL device traffic.

Format notes (what the real files look like)
  * Header lines start with '#'.  `#fields` lists the column names, tab separated.
  * Missing values are '-' (or '(empty)').
  * IoT-23 appends two columns, `label` and `detailed-label`.  In the real files the last three
    columns (tunnel_parents, label, detailed-label) are separated by SPACES instead of tabs, so we
    split the final cell on whitespace.  Both layouts are handled.
  * Zeek does not record MAC addresses.  We derive a stable pseudo-MAC from the IP so the
    inventory code (which keys on MAC) keeps working.

Limits (state these honestly in the report)
  * IPv6 conversations are skipped (the monitor is IPv4).
  * Zeek summarises a conversation, so per-packet timing inside a flow is not available.
  * Files can be many GB: lines are streamed, and `max_flows` caps memory.
"""
import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Iterator

from .flows import Flow

MISSING = ("-", "(empty)", "")
LABEL_WORDS = ("Benign", "Malicious")


_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


@lru_cache(maxsize=500_000)
def pseudo_mac(ip: str) -> str:
    """Stable fake MAC from an IPv4 address (locally-administered range 02:00:...)."""
    o = ipaddress.ip_address(ip).packed
    return "02:00:" + ":".join(f"{b:02x}" for b in o)


def _num(v: str, cast=float, default=0):
    if v in MISSING:
        return default
    try:
        return cast(v)
    except ValueError:
        return default


def _split_label_tail(cell: str) -> tuple[str, str]:
    """'(empty)   Malicious   PartOfAHorizontalPortScan' -> ('Malicious', 'PartOfAHorizontalPortScan')."""
    parts = cell.split()
    for i, w in enumerate(parts):
        if w.lower() in ("benign", "malicious"):
            detail = parts[i + 1] if i + 1 < len(parts) else "-"
            return w.capitalize(), detail
    return "", ""


def iter_conn_log(path) -> Iterator[Flow]:
    """Yield one Flow per IPv4 line of a Zeek conn.log (labelled or not), streaming the file."""
    fields: list[str] = []
    idx: dict[str, int] = {}
    base: dict[str, int] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n").rstrip("\r")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#fields"):
                    cols = line.split("\t")[1:]
                    # IoT-23 glues the last columns with spaces: split any cell holding several names
                    fields = [w for c in cols for w in c.split()]
                    idx = {n: i for i, n in enumerate(fields)}
                    base = {k: idx[k] for k in idx if k not in ("tunnel_parents", "label", "detailed-label")}
                continue
            if not idx:
                continue                                  # data before a #fields header: not a conn.log
            cells = line.split("\t")
            try:
                get = lambda k: cells[base[k]] if k in base and base[k] < len(cells) else "-"
                src, dst = get("id.orig_h"), get("id.resp_h")
            except KeyError:
                continue
            if not (_IPV4.match(src) and _IPV4.match(dst)):       # IPv6, garbage lines
                continue
            tail = cells[-1] if len(cells) > len(base) - 1 else ""
            label, detail = _split_label_tail(" ".join(cells[len(base):]) if len(cells) > len(base) else tail)
            ts = _num(get("ts"))
            dur = _num(get("duration"))
            proto = get("proto").lower()
            state = get("conn_state")
            o_pkts, r_pkts = _num(get("orig_pkts"), int), _num(get("resp_pkts"), int)
            o_b = _num(get("orig_ip_bytes"), int) or _num(get("orig_bytes"), int)
            r_b = _num(get("resp_ip_bytes"), int) or _num(get("resp_bytes"), int)
            if proto == "icmp" or proto not in ("tcp", "udp"):
                sp, dp = 0, 0
            else:
                sp, dp = _num(get("id.orig_p"), int), _num(get("id.resp_p"), int)
            yield Flow(
                start=ts, end=ts + max(dur, 0.0), proto=proto, src_ip=src, src_port=sp, dst_ip=dst, dst_port=dp,
                src_mac=pseudo_mac(src), dst_mac=pseudo_mac(dst),
                pkts_fwd=o_pkts, pkts_rev=r_pkts, bytes_fwd=o_b, bytes_rev=r_b,
                closed=state not in ("S0", "S1", "OTH", "-"), label=label, detail=detail)


def read_conn_log(path, max_flows: int | None = None) -> list[Flow]:
    """Read up to `max_flows` flows (the first ones in the file), sorted by start time."""
    out: list[Flow] = []
    for f in iter_conn_log(path):
        out.append(f)
        if max_flows and len(out) >= max_flows:
            break
    out.sort(key=lambda f: f.start)
    return out


def is_conn_log(path) -> bool:
    p = Path(path)
    return p.name.startswith("conn.log") or p.suffix == ".labeled"
