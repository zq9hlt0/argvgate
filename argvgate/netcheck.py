"""Host extraction and normalization for network checks."""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

_URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*)://([^\s/?#\\]*)")
_SCP_RE = re.compile(r"^(?:[^@/\s:]+@)?([A-Za-z0-9._-]+|\[[0-9a-fA-F:.]+\]):(?!//)[^\s]*$")


def _inet_aton_loose(host: str) -> Optional[str]:
    """Parse the legacy IPv4 forms libc accepts: 2130706433, 0x7f.1, 0177.0.0.1."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums: List[int] = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0") and p.isdigit():
                nums.append(int(p, 8))
            elif p.isdigit():
                nums.append(int(p, 10))
            else:
                return None
        except ValueError:
            return None
    *head, last = nums
    if any(h > 255 for h in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for h in head:
        value = (value << 8) | h
    value = (value << (8 * (4 - len(head)))) | last
    return str(ipaddress.IPv4Address(value))


def normalize_host(raw: str) -> str:
    h = raw.strip()
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    if h.startswith("["):
        end = h.find("]")
        if end > 0:
            h = h[1:end]
            try:
                ip = ipaddress.IPv6Address(h.split("%")[0])
                if ip.ipv4_mapped:
                    return str(ip.ipv4_mapped)
                return str(ip)
            except ValueError:
                return h.lower()
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    h = h.rstrip(".").lower()
    ip4 = _inet_aton_loose(h)
    if ip4:
        return ip4
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


def hosts_in(text: str) -> List[str]:
    out: List[str] = []
    for m in _URL_RE.finditer(text):
        scheme = m.group(1).lower()
        if scheme in ("file",):
            continue
        host = m.group(2)
        if host:
            out.append(normalize_host(host))
    return out


def scp_host(text: str) -> Optional[str]:
    m = _SCP_RE.match(text)
    if m and "/" not in text.split(":", 1)[0]:
        return normalize_host(m.group(1))
    return None


def host_matches(host: str, patterns: List[str]) -> bool:
    for pat in patterns:
        pat = pat.strip().lower()
        if "/" in pat:
            try:
                net = ipaddress.ip_network(pat, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                pass
            continue
        if pat.startswith("*."):
            if host.endswith(pat[1:]) and host != pat[2:]:
                return True
        elif host == normalize_host(pat):
            return True
    return False
