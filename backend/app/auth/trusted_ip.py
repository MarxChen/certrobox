"""Per-account trusted source IPs (like FortiGate trusted hosts).

An empty list means no restriction.
"""

import ipaddress
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.client_ip import IPAddress
from app.core.config import IPNetwork
from app.models import UserTrustedIP


class TrustedIPError(ValueError):
    pass


@dataclass(frozen=True)
class TrustedIPEntry:
    network: IPNetwork
    note: str | None


def parse_network(value: str) -> IPNetwork:
    """Single IP or CIDR. Host bits must be zero (``10.0.0.5/24`` is rejected as ambiguous)."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        raise TrustedIPError("invalid_network") from None
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None:
        raise TrustedIPError("use_ipv4_notation")
    return net


def validate_entries(raw: list[tuple[str, str | None]], max_entries: int) -> list[TrustedIPEntry]:
    if len(raw) > max_entries:
        raise TrustedIPError("too_many_entries")
    entries: list[TrustedIPEntry] = []
    seen: set[IPNetwork] = set()
    for value, note in raw:
        net = parse_network(value)
        if net in seen:
            raise TrustedIPError("duplicate_entry")
        seen.add(net)
        entries.append(TrustedIPEntry(net, (note or "").strip() or None))
    return entries


def is_allowed(networks: list[IPNetwork], ip: IPAddress | None) -> bool:
    if not networks:
        return True
    if ip is None:
        return False
    # Membership across IP versions is simply False, never an error.
    return any(ip in net for net in networks)


async def load_networks(db: AsyncSession, user_id: uuid.UUID) -> list[IPNetwork]:
    values = await db.scalars(select(UserTrustedIP.network).where(UserTrustedIP.user_id == user_id))
    return [ipaddress.ip_network(str(v)) for v in values]


async def load_entries(db: AsyncSession, user_id: uuid.UUID) -> list[UserTrustedIP]:
    rows = await db.scalars(
        select(UserTrustedIP)
        .where(UserTrustedIP.user_id == user_id)
        .order_by(UserTrustedIP.created_at, UserTrustedIP.id)
    )
    return list(rows)
