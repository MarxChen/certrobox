"""Address guard: outbound connections never reach the platform itself or cloud metadata.

Blocked: loopback, link-local (incl. 169.254.169.254), multicast, unspecified, reserved, the
AWS IPv6 metadata address, and the whole Docker range (``CRX_DOCKER_NETWORK``). Private
(RFC 1918 / ULA) addresses are allowed: customers' on-premises IdPs live there. Every address
a name resolves to must pass; the connection then goes to the address that was checked.
"""

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable

from app.core.config import IPNetwork, Settings
from app.egress.errors import EGRESS_NOT_ALLOWED, EGRESS_UNREACHABLE, EgressError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[IPAddress]]]

_METADATA_V6 = ipaddress.ip_address("fd00:ec2::254")


def _normalize(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_blocked(ip: IPAddress, docker_network: IPNetwork | None) -> bool:
    ip = _normalize(ip)
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or ip == _METADATA_V6
    ):
        return True
    return (
        docker_network is not None
        and ip.version == docker_network.version
        and (ip in docker_network)
    )


async def system_resolver(host: str, port: int) -> list[IPAddress]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise EgressError(EGRESS_UNREACHABLE) from None
    return list(dict.fromkeys(ipaddress.ip_address(info[4][0]) for info in infos))


async def resolve_checked(
    host: str, port: int, settings: Settings, resolver: Resolver
) -> IPAddress:
    """The address to connect to, after every resolved address passed the guard."""
    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    addresses = [literal] if literal is not None else await resolver(host, port)
    if not addresses:
        raise EgressError(EGRESS_UNREACHABLE)
    if any(is_blocked(a, settings.docker_network) for a in addresses):
        raise EgressError(EGRESS_NOT_ALLOWED)
    return _normalize(addresses[0])
