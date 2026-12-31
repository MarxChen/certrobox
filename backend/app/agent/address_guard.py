"""Is the SSL Check address the place the push is about to change (M5 WP-4e)?

A push is rolled back when the address does not present the new certificate afterwards. With a
wrong address that undoes a change that worked, so the precheck compares first and stops before
anything is written:

- ``Place.addresses`` known (a device that tells where the certificate is served, FortiADC):
  the address must be one of them. Behind NAT or a load balancer a right address is not, so a
  differing address is accepted, with a warning, when it presents what the place serves now,
  unless that is a factory certificate every such device has (M5 WP-4h);
- otherwise the address must present what the place uses now.

Where each virtual server has its own address (M5 WP-4m), each must be that server's, not another
one's of the same certificate.

A certificate added beside others (SNI, M5 WP-4k) is picked by name: no other one of the place may
be for the address's name (``name_taken``).

A virtual server that refuses clients without SNI cannot be checked at an address without a domain
(``name_missing``, M5 WP-4r): that push would only end unconfirmed.

What cannot be judged (no answer, or the device does not tell) is left to the check after the
push, as before. Pure functions: the runner does the reading.
"""

import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from cryptography import x509

from app.agent.protocol import CheckAttempt, Verdict
from app.checker.hostname import named_for
from app.connectors.base import (
    ADDRESSES_CUT,
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    FACTORY_KEY_DETAIL,
    PUBLIC_KEY_DETAIL,
    USED_BY_MAX,
    DeviceInventory,
    ParamValue,
    ScopeOption,
    find_option,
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
    # With ``server`` (``place_of``): where the other virtual servers of the scope listen.
    others: tuple[str, ...] = ()
    # ``PUBLIC_KEY_DETAIL`` of the scope's own certificate; None while there is none.
    own_key: str | None = None
    # ``CLIENT_SNI_DETAIL``: every virtual server here refuses clients that send no name.
    needs_name: bool = False

    def listed(self) -> str:
        return ", ".join(self.addresses)


def is_gone(
    found: DeviceInventory,
    service: str,
    scope: Mapping[str, ParamValue],
    server: str,
    adds_entry: str | None = None,
) -> bool:
    """The device lists the scope and all its users, and ``server`` is not one (M5 WP-4m)."""
    mine = find_option(found.scopes.get(service, ()), scope, adds_entry)
    return mine is not None and server not in mine.used_by and len(mine.used_by) < USED_BY_MAX


def place_of(
    found: DeviceInventory,
    service: str,
    scope: Mapping[str, ParamValue],
    server: str | None = None,
    adds_entry: str | None = None,
) -> Place | None:
    """The scope in what the device offers; ``None`` when it is not listed. With ``server`` (one
    of its users, M5 WP-4m) only the address of that one. With ``adds_entry``
    (``TargetInfo.adds_entry``) also a scope whose entry is still to be added."""
    options = found.scopes.get(service, ())
    mine = find_option(options, scope, adds_entry)
    if mine is None:
        return None

    def together(option: ScopeOption) -> bool:
        # The same virtual servers: the other certificates of the same group.
        return option is mine or (bool(mine.used_by) and option.used_by == mine.used_by)

    details = [o.details for o in options if together(o) and o.details.get(PUBLIC_KEY_DETAIL)]
    segments = mine.details.get(ADDRESSES_DETAIL, "").split(";")
    sni = mine.details.get(CLIENT_SNI_DETAIL, "").split(";")
    others: list[str] = []
    if server is not None:
        # One segment per name in ``used_by``; none for those that did not fit.
        of = dict(zip(mine.used_by, segments, strict=False))
        segments = [of.pop(server, "")]
        others = [s for s in of.values() if s and s != ADDRESSES_CUT]
        sni = [dict(zip(mine.used_by, sni, strict=False)).get(server, "")]
    return Place(
        public_keys=frozenset(d[PUBLIC_KEY_DETAIL] for d in details),
        factory_keys=frozenset(d[PUBLIC_KEY_DETAIL] for d in details if FACTORY_KEY_DETAIL in d),
        addresses=tuple(s for s in segments if s and s != ADDRESSES_CUT),
        incomplete=any(s in ("", ADDRESSES_CUT) for s in segments),
        others=tuple(others),
        own_key=mine.details.get(PUBLIC_KEY_DETAIL) if dict(mine.scope) == dict(scope) else None,
        needs_name=all(value == "enable" for value in sni),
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

    def listed(ip: str, segments: Sequence[str]) -> bool:
        return any(_includes(s, ip, confirm.port) for s in segments)

    # Another virtual server of the scope presents the same certificate: that proves nothing
    # about this one.
    if any(listed(ip, place.others) and not listed(ip, place.addresses) for ip in ips):
        return AddressVerdict.WRONG_ADDRESS
    if place.addresses and ips:
        if all(listed(ip, place.addresses) for ip in ips):
            return AddressVerdict.OK
        if not place.incomplete:
            proven = ours and presented.isdisjoint(place.factory_keys - {new_key})
            return AddressVerdict.ELSEWHERE if proven else AddressVerdict.WRONG_ADDRESS
    if not presented or not place.public_keys or ours or new_key in place.public_keys:
        return AddressVerdict.OK
    return AddressVerdict.WRONG_CERTIFICATE


def name_missing(confirm: Target, attempt: CheckAttempt, place: Place) -> bool:
    """M5 WP-4r: the address has no domain, so the check sends no name (SNI), and the virtual
    server refuses clients without one: it did not answer, nor will it after the push."""
    return place.needs_name and confirm.sni is None and attempt.verdict is Verdict.UNREACHABLE


def name_taken(
    confirm: Target,
    leaves: Mapping[str, x509.Certificate],
    leaf_keys: Mapping[str, str],
    own_key: str | None,
) -> bool:
    """M5 WP-4k (K-6), for a certificate added beside others: the address answers the name with
    another certificate that is for it, so the device would not pick the new one. The place's
    certificate for no name in particular answers too, but is not for this one. ``own_key``:
    the public key of the certificate the place has now, None before the first push."""
    return any(
        named_for(leaf, confirm.host) and (own_key is None or leaf_keys.get(sha256) != own_key)
        for sha256, leaf in leaves.items()
    )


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
