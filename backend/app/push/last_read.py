"""What the screens take from a target's last device read (``target_inventory``, M5 WP-2b).

* :func:`usages`: where the scope of a binding or a push job is used on the device, for example
  the virtual servers behind a FortiADC certificate group (M5 WP-2e, WP-4j).
* :func:`known_certificates`: which certificates of the read are in the certificate library
  (M5 WP-4j P-8), so the screens can show them under the library's name.

Stored data only: the device is not contacted.
"""

import re
import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import InventoryRecord, ScopeOptionRecord
from app.auth.principal import Principal
from app.certs.parse import public_key_pin
from app.certs.scope import read_filter
from app.connectors.base import (
    ADDRESSES_CUT,
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    PUBLIC_KEY_DETAIL,
    SERVER_PROFILES_DETAIL,
    find_option,
)
from app.models import Certificate, CertificateSite, CertVersion, Target, TargetInventory

# The names CertRoboX gives on a device end in the certificate's expiry date; after ``_`` those in a
# VDOM of FortiADC (M5 WP-4s).
_EXPIRY_SUFFIX = re.compile(r"[-_](\d{8})$")


@dataclass(frozen=True)
class Place:
    """One scope of one target; ``tenant_id`` is the organization its row belongs to."""

    target_id: uuid.UUID
    tenant_id: uuid.UUID
    service: str
    scope: Mapping[str, Any]
    # ``Binding.adds_entry``: the entry may not be on the device yet; it will be used where the
    # others of its list are.
    adds_entry: str | None = None


@dataclass(frozen=True)
class Usage:
    """``addresses``, ``client_sni`` (FortiADC, M5 WP-4l) and ``profiles`` (WP-4m) have one entry
    per name in ``used_by``, None where the read does not tell; empty when it tells for none.
    ``is_default`` (WP-4k): the certificate for clients that ask for none of the group's
    domains, told only when the group has several. ``certificates`` (WP-4q): how many the group
    has on the device; 1 for a place that holds one certificate."""

    used_by: list[str]
    read_at: datetime
    addresses: list[str | None]
    client_sni: list[bool | None]
    profiles: list[str | None]
    is_default: bool = False
    certificates: int = 1


def _certificates(options: Sequence[ScopeOptionRecord], scope: Mapping[str, Any]) -> int:
    """The entries of the list ``scope`` is an entry of."""

    def group(of: Mapping[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in of.items() if key != "member"}

    return sum(group(o.scope) == group(scope) for o in options)


def _is_default(
    options: Sequence[ScopeOptionRecord], option: ScopeOptionRecord, scope: Mapping[str, Any]
) -> bool:
    return (
        option.scope == scope
        and option.details.get("default") == "enable"
        and _certificates(options, scope) > 1
    )


def _per_user(option: ScopeOptionRecord, detail: str) -> list[str | None]:
    """A detail with one segment per name in ``used_by`` (``ADDRESSES_DETAIL``)."""
    text = option.details.get(detail)
    if not text:
        return []
    # What did not fit is unknown, like an empty segment.
    known = [s if s and s != ADDRESSES_CUT else None for s in text.split(";")]
    size = len(option.used_by)
    return (known + [None] * size)[:size]


def _profiles(option: ScopeOptionRecord) -> list[str | None]:
    """The client SSL profile of each name in ``used_by``. The read has them one by one only
    when there are several; those of a group shared by every VDOM are ``<VDOM>: <profile>``."""
    if each := _per_user(option, SERVER_PROFILES_DETAIL):
        return each
    only = option.details.get("profile")
    if not only or ", " in only:
        return []
    if option.scope.get("vdom") == "global":
        only = only.partition(": ")[2] or only
    return [only] * len(option.used_by)


@dataclass(frozen=True)
class KnownCertificate:
    """A certificate on the device that is a version of one in the library. ``version_no`` is
    None when several versions share the key and the device's name does not tell which."""

    object_name: str
    certificate_id: uuid.UUID
    certificate_name: str
    version_no: int | None


async def usages(db: AsyncSession, places: Mapping[uuid.UUID, Place]) -> dict[uuid.UUID, Usage]:
    """The usage of each place its target's last read lists; ``places`` by any id of the
    caller's. The caller must already be allowed to read every target in ``places``. A read
    counts only for the target's own organization (the database also enforces this with a
    composite foreign key; the check here is defence in depth), and one that no longer validates
    is skipped."""
    scoped = {key: place for key, place in places.items() if place.scope}
    if not scoped:
        return {}
    reads: dict[tuple[uuid.UUID, uuid.UUID], tuple[datetime, InventoryRecord]] = {}
    for row in await db.scalars(
        select(TargetInventory).where(
            TargetInventory.target_id.in_({place.target_id for place in scoped.values()})
        )
    ):
        try:
            record = InventoryRecord.model_validate(row.data)
        except ValidationError:
            continue
        reads[row.target_id, row.tenant_id] = (row.read_at, record)
    found: dict[uuid.UUID, Usage] = {}
    for key, place in scoped.items():
        read = reads.get((place.target_id, place.tenant_id))
        if read is None:
            continue
        options = read[1].scopes.get(place.service, [])
        option = find_option(options, place.scope, place.adds_entry)
        if option is None:
            continue
        found[key] = Usage(
            used_by=list(option.used_by),
            read_at=read[0],
            addresses=_per_user(option, ADDRESSES_DETAIL),
            client_sni=[
                None if value is None else value == "enable"
                for value in _per_user(option, CLIENT_SNI_DETAIL)
            ],
            profiles=_profiles(option),
            is_default=_is_default(options, option, place.scope),
            certificates=_certificates(options, option.scope),
        )
    return found


def _device_certificates(inventory: Mapping[str, Any]) -> set[tuple[str, str]]:
    """The (name, public key hash) of every certificate the read's places use; empty for kinds
    that do not report the key."""
    try:
        record = InventoryRecord.model_validate(inventory)
    except ValidationError:
        return set()
    return {
        (name, pin)
        for options in record.scopes.values()
        for option in options
        if (name := option.details.get("certificate"))
        and (pin := option.details.get(PUBLIC_KEY_DETAIL))
    }


@dataclass(frozen=True)
class _Version:
    certificate_id: uuid.UUID
    certificate_name: str
    version_no: int
    expires: str


def _match(object_name: str, versions: Iterable[_Version]) -> KnownCertificate | None:
    """The one certificate ``object_name`` can be, of ``versions`` with its public key. A renewed
    certificate may keep its key: the expiry date in the name tells the versions apart."""
    candidates = list(versions)
    if suffix := _EXPIRY_SUFFIX.search(object_name):
        candidates = [v for v in candidates if v.expires == suffix[1]]
    if len({v.certificate_id for v in candidates}) != 1:
        return None
    numbers = {v.version_no for v in candidates}
    return KnownCertificate(
        object_name=object_name,
        certificate_id=candidates[0].certificate_id,
        certificate_name=candidates[0].certificate_name,
        version_no=numbers.pop() if len(numbers) == 1 else None,
    )


async def known_certificates(
    db: AsyncSession, principal: Principal, target: Target, inventory: Mapping[str, Any] | None
) -> list[KnownCertificate]:
    """The certificates of ``inventory`` that a binding of ``target`` could have (W2-b): of its
    organization, shared by all of it or linked to the target's Site, and readable by the caller.
    Anything else stays unknown, as if it were not in the library."""
    on_device = _device_certificates(inventory or {})
    if not on_device:
        return []
    pins = {pin for _, pin in on_device}
    links = select(CertificateSite.certificate_id).where(
        CertificateSite.certificate_id == Certificate.id
    )
    rows = await db.execute(
        select(
            Certificate.id,
            Certificate.name,
            CertVersion.version_no,
            CertVersion.not_after,
            CertVersion.leaf_der,
        )
        .join(CertVersion, CertVersion.certificate_id == Certificate.id)
        .where(
            Certificate.tenant_id == target.tenant_id,
            read_filter(principal),
            or_(
                ~links.exists(),
                links.where(CertificateSite.site_id == target.site_id).exists(),
            ),
        )
    )
    versions: dict[str, list[_Version]] = defaultdict(list)
    for certificate_id, name, version_no, not_after, leaf_der in rows:
        pin = public_key_pin(x509.load_der_x509_certificate(leaf_der))
        if pin in pins:
            expires = f"{not_after.astimezone(UTC):%Y%m%d}"
            versions[pin].append(_Version(certificate_id, name, version_no, expires))
    matches = (_match(name, versions[pin]) for name, pin in sorted(on_device))
    return [match for match in matches if match is not None]
