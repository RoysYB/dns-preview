"""Input validation and SSRF protection.

The key idea: this tool only EVER opens connections to the IP address the user
typed in. It never resolves the domain through DNS (that is the whole point of
the tool), so DNS-rebinding cannot redirect us to an internal address. What we
must guarantee is that the typed IP is a public, routable address.
"""
import ipaddress
import re
import time
from collections import defaultdict, deque

from .config import settings

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Cloud metadata endpoints - blocked even in lab mode.
_METADATA = {
    ipaddress.ip_address("169.254.169.254"),   # AWS / GCP / Azure / most clouds
    ipaddress.ip_address("169.254.170.2"),     # AWS ECS task metadata
    ipaddress.ip_address("100.100.100.200"),   # Alibaba Cloud
    ipaddress.ip_address("fd00:ec2::254"),     # AWS IPv6 metadata
}

# IPv6 ranges that can embed an IPv4 address and be used to sneak past filters.
_TRANSITION_NETS = [
    ipaddress.ip_network("64:ff9b::/96"),      # NAT64
    ipaddress.ip_network("2002::/16"),         # 6to4
    ipaddress.ip_network("2001::/32"),         # Teredo
]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_hostname(value: str) -> str:
    """Return a clean lowercase ASCII hostname or raise ValueError."""
    v = value.strip().lower()
    if "://" in v:                      # tolerate pasted URLs
        v = v.split("://", 1)[1]
    v = re.split(r"[/?#]", v, maxsplit=1)[0]
    if "@" in v:
        raise ValueError("Enter only a hostname (no username)")
    if ":" in v:
        raise ValueError("Enter the hostname without a port (use the Port field)")
    v = v.rstrip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid internationalised hostname")
    if not v:
        raise ValueError("Hostname is required")
    if len(v) > 253:
        raise ValueError("Hostname is too long")
    if _is_ip(v):
        raise ValueError("Enter a domain name here, not an IP address")
    labels = v.split(".")
    if len(labels) < 2:
        raise ValueError("Enter a full domain such as shop.example.com")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"'{v}' is not a valid hostname")
    if labels[-1].isdigit():
        raise ValueError(f"'{v}' is not a valid hostname")
    return v


def blocked_reason(ip) -> str | None:
    """Return why this IP must not be contacted, or None if it is allowed."""
    if ip in _METADATA:
        return "Cloud metadata addresses are blocked"
    if ip.version == 6 and any(ip in net for net in _TRANSITION_NETS):
        return "IPv6 transition addresses (NAT64/6to4/Teredo) are blocked"
    if ip.is_unspecified:
        return "Unspecified addresses (0.0.0.0 / ::) are blocked"
    if ip.is_multicast:
        return "Multicast addresses are blocked"
    if ip.is_link_local:
        return "Link-local addresses are blocked"
    if ip.is_reserved:
        return "Reserved addresses are blocked"
    if settings.allow_private_ips:
        return None                      # lab mode: private + loopback allowed
    if not ip.is_global:
        return ("Private, loopback and shared-range addresses are blocked "
                "(only public IPs can be previewed)")
    return None


def validate_destination_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError("Not a valid IPv4 or IPv6 address")
    if ip.version == 6 and ip.ipv4_mapped:        # ::ffff:10.0.0.1 -> 10.0.0.1
        ip = ip.ipv4_mapped
    reason = blocked_reason(ip)
    if reason:
        raise ValueError(reason)
    return str(ip)


class RateLimiter:
    """Tiny in-memory sliding-window limiter (per key, per 60 s)."""

    def __init__(self, limit: int, window: float = 60.0):
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        if len(self._hits) > 10_000:                 # keep memory bounded
            for k in [k for k, v in self._hits.items() if not v]:
                del self._hits[k]
        return True
