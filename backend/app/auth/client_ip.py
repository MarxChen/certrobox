"""Determine the real client IP.

Only nginx on crx_ingress (``CRX_TRUSTED_PROXIES``) may tell us the client address, through
the ``X-Real-IP`` header that nginx overwrites on every request. Forwarding headers from any
other peer are ignored, so a client cannot spoof its source by sending ``X-Forwarded-For``,
``X-Real-IP`` or ``Forwarded`` itself. uvicorn runs with ``--no-proxy-headers`` so this is the
only place the decision is made.
"""

import ipaddress
from collections.abc import Iterable, Mapping

from app.core.config import IPNetwork

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

REAL_IP_HEADER = "x-real-ip"


def parse_ip(value: str | None) -> IPAddress | None:
    """Parse a single IP; IPv4-mapped IPv6 (``::ffff:a.b.c.d``) is normalised to IPv4."""
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def resolve_client_ip(
    peer: str | None,
    headers: Mapping[str, str],
    trusted_proxies: Iterable[IPNetwork],
) -> IPAddress | None:
    """Return the client IP, or ``None`` when it cannot be determined (treated as untrusted)."""
    peer_ip = parse_ip(peer)
    if peer_ip is None:
        return None
    if not any(peer_ip in net for net in trusted_proxies):
        return peer_ip
    # The peer is our nginx. It sets exactly one address; anything else means a misconfigured
    # proxy, and we fall back to the peer address (which no account trusts) to fail closed.
    forwarded = parse_ip(headers.get(REAL_IP_HEADER))
    return forwarded if forwarded is not None else peer_ip
