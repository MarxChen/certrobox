"""Is the SSL Check address the place the push is about to change (M5 WP-4e)?

A push is rolled back when the address does not present the new certificate afterwards. With a
wrong address that undoes a change that worked, so the precheck compares first and stops before
anything is written:

- ``Place.addresses`` known (a device that tells where the certificate is served, FortiADC):
  the address must be one of them. Behind NAT or a load balancer a right address is not, so a
  differing address is accepted, with a warning, when it presents what the place serves now,
  unless that is a factory certificate every such device has (M5 WP-4h);
- otherwise the address must present what the place uses now.

What cannot be judged (no answer, or the device does not tell) is left to the check after the
push, as before. Pure functions: the runner does the reading.
"""

import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from app.agent.protocol import CheckAttempt, Verdict
from app.connectors.base import (
    ADDRESSES_CUT,
    ADDRESSES_DETAIL,
    FACTORY_KEY_DETAIL,
    PUBLIC_KEY_DETAIL,
    DeviceInventory,
    ParamValue,
    ScopeOption,
)
from app.probe import Target
from app.probe.result import OK


class AddressVerdict(StrEnum):
    OK = "ok"
    # Accepted, but not an address the device names for this place.
    ELSEWHERE = "elsewhere"
    # Not an address of this place, and it does not present its certificate either.
    WRONG_ADDRESS = "wrong_address"
    # The place's addresses are not known; it presents another certificate.
    WRONG_CERTIFICATE = "wrong_certificate"


@dataclass(frozen=True)
class Place:
    """What the device tells about the binding's scope. Empty: it does not tell."""

    # ``PUBLIC_KEY_DETAIL`` of every certificate it may present (SNI: the group's members).
    public_keys: frozenset[str] = frozenset()
    # ``ADDRESSES_DETAIL`` segments, one per virtual server.
    addresses: tuple[str, ...] = ()
    # Some address is not in the list (it was cut, or a server has none we can read).
    incomplete: bool = False
    # Those of ``public_keys`` that every device of the kind has (``FACTORY_KEY_DETAIL``).
    factory_keys: frozenset[str] = frozenset()

    def listed(self) -> str:
        return ", ".join(self.addresses)


def place_of(found: DeviceInventory, service: str, scope: Mapping[str, ParamValue]) -> Place | None:
    """The scope in what the device offers; ``None`` when it is not listed."""
    options = found.scopes.get(service, ())
    mine = next((o for o in options if dict(o.scope) == dict(scope)), None)
    if mine is None:
        return None

    def together(option: ScopeOption) -> bool:
        # The same virtual servers: the other certificates of the same group.
        return option is mine or (bool(mine.used_by) and option.used_by == mine.used_by)

    details = [o.details for o in options if together(o) and o.details.get(PUBLIC_KEY_DETAIL)]
    segments = mine.details.get(ADDRESSES_DETAIL, "").split(";")
    return Place(
        public_keys=frozenset(d[PUBLIC_KEY_DETAIL] for d in details),
        factory_keys=frozenset(d[PUBLIC_KEY_DETAIL] for d in details if FACTORY_KEY_DETAIL in d),
        addresses=tuple(s for s in segments if s and s != ADDRESSES_CUT),
        incomplete=any(s in ("", ADDRESSES_CUT) for s in segments),
    )


def _includes(segment: str, ip: str, port: int) -> bool:
    """``segment`` is ``<ip>:<ports>``: ports and ranges as the device writes them."""
    host, _, ports = segment.rpartition(":")
    try:
        if ipaddress.ip_address(host.strip("[]")) != ipaddress.ip_address(ip):
            return False
        for part in ports.split():
            first, _, last = part.partition("-")
            if int(first) <= port <= int(last or first):
                return True
    except ValueError:
        return False
    return False


def _connected(attempt: CheckAttempt, confirm: Target) -> list[str]:
    fixed = confirm.ip or confirm.host_ip
    return [str(fixed)] if fixed is not None else [a.ip for a in attempt.addresses]


def judge_place(
    confirm: Target,
    attempt: CheckAttempt,
    leaf_keys: Mapping[str, str],
    place: Place,
    new_key: str,
) -> AddressVerdict:
    """A device that names no fingerprint but tells the place's public keys and addresses.
    ``leaf_keys``: the public key of each leaf ``attempt`` saw."""
    ips = _connected(attempt, confirm)
    presented = {
        leaf_keys.get(a.leaf, "")
        for a in attempt.addresses
        if a.result == OK and a.leaf is not None
    }
    ours = bool(presented) and presented <= place.public_keys | {new_key}
    if place.addresses and ips:
        if all(any(_includes(s, ip, confirm.port) for s in place.addresses) for ip in ips):
            return AddressVerdict.OK
        if not place.incomplete:
            proven = ours and presented.isdisjoint(place.factory_keys - {new_key})
            return AddressVerdict.ELSEWHERE if proven else AddressVerdict.WRONG_ADDRESS
    if not presented or not place.public_keys or ours or new_key in place.public_keys:
        return AddressVerdict.OK
    return AddressVerdict.WRONG_CERTIFICATE


def judge_certificate(attempt: CheckAttempt, current: str, new: str) -> AddressVerdict:
    """A device that tells the fingerprint of the certificate the place uses now. When that is
    the new one already, an earlier push may still be waiting for the service to restart."""
    presented = {a.leaf for a in attempt.addresses if a.result == OK and a.leaf is not None}
    if attempt.verdict is not Verdict.MISMATCH or current == new or presented <= {current, new}:
        return AddressVerdict.OK
    return AddressVerdict.WRONG_CERTIFICATE


def is_management(confirm: Target, attempt: CheckAttempt, address: str, port: int) -> bool:
    """``confirm`` is the management interface the agent itself connects to."""
    ips: Sequence[str] = _connected(attempt, confirm)
    return confirm.port == port and bool(ips) and all(ip == address for ip in ips)
