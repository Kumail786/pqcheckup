"""SSRF guard: which IP addresses a public-only scan may never touch (IMPLEMENTATION_PLAN §5.1).

``forbidden_reason`` is a pure function. It is applied to *every* resolved address under
``IpPolicy.PUBLIC_ONLY`` (see :mod:`pqcheckup.net.resolve`) and re-checked on the pinned address
right before each connection (see :mod:`pqcheckup.net.connect`).
"""

from __future__ import annotations

import ipaddress
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

__all__ = ["EXTRA_BLOCKED", "forbidden_reason", "parse_ip"]

# Networks blocked on top of the ``ipaddress`` flags, each with the reason shown to the user.
# Several overlap with ``is_private``/``is_reserved``; they are listed so the reason is specific.
EXTRA_BLOCKED: tuple[tuple[IPv4Network | IPv6Network, str], ...] = (
    (IPv4Network("0.0.0.0/8"), "this-network"),
    (IPv4Network("100.64.0.0/10"), "carrier-grade NAT"),
    (IPv4Network("169.254.169.254/32"), "cloud metadata"),
    (IPv4Network("169.254.0.0/16"), "link-local"),
    (IPv4Network("168.63.129.16/32"), "cloud metadata"),  # Azure wire server
    (IPv4Network("192.0.0.0/24"), "IETF protocol assignment"),
    (IPv4Network("198.18.0.0/15"), "benchmarking"),
    (IPv4Network("224.0.0.0/4"), "multicast"),
    (IPv4Network("255.255.255.255/32"), "broadcast"),
    (IPv4Network("240.0.0.0/4"), "reserved"),
    (IPv6Network("::/128"), "unspecified"),
    (IPv6Network("::1/128"), "loopback"),
    (IPv6Network("fd00:ec2::254/128"), "cloud metadata"),  # AWS IMDS over IPv6
    (IPv6Network("fc00::/7"), "unique-local"),
    (IPv6Network("fe80::/10"), "link-local"),
    (IPv6Network("fec0::/10"), "site-local (deprecated)"),
    (IPv6Network("ff00::/8"), "multicast"),
)

_NAT64 = (IPv6Network("64:ff9b::/96"), IPv6Network("64:ff9b:1::/48"))
_SIX_TO_FOUR = IPv6Network("2002::/16")
_TEREDO = IPv6Network("2001::/32")


def parse_ip(text: str) -> IPv4Address | IPv6Address | None:
    """Parse an IP literal (``[v6]`` brackets allowed); ``None`` when ``text`` is not one."""
    candidate = text.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def forbidden_reason(ip: IPv4Address | IPv6Address) -> str | None:
    """Return why ``ip`` must not be scanned under ``PUBLIC_ONLY``, or ``None`` if it is public.

    Reasons are short nouns used in ``BlockedAddress`` messages ("loopback", "private", ...).
    """
    if isinstance(ip, IPv6Address):
        if ip.scope_id:
            return "scoped"
        # Embedded-IPv4 forms are refused outright: they can smuggle a private v4 address.
        if ip.ipv4_mapped is not None:
            return "ipv4-mapped"
        if any(ip in net for net in _NAT64):
            return "nat64"
        if ip in _SIX_TO_FOUR:
            return "6to4"
        if ip in _TEREDO:
            return "teredo"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    for net, reason in EXTRA_BLOCKED:
        if ip.version == net.version and ip in net:
            return reason
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    if not ip.is_global:
        return "non-public"
    return None
