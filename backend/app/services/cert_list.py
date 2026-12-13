"""Certificate list queries (M2 WP-7a): expiry status, filters, sort, counts and issuers.

The expiry status is computed in SQL (``expiry_columns``) so the list, its filters, its sort
and the status counts all use one definition; it gives the same answers as
:func:`app.certs.expiry.expiry_status` (tested on the boundaries). Every query starts from
``read_filter``: certificates outside the caller's scope are never counted or listed.
"""

import re
import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    ColumnElement,
    DateTime,
    Integer,
    LargeBinary,
    Select,
    and_,
    case,
    cast,
    column,
    exists,
    func,
    literal,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principal import Principal
from app.certs.expiry import SECONDS_PER_DAY, ExpiryStatus
from app.certs.scope import read_filter
from app.models import Certificate, CertVersion, CsrRequest, CsrStatus, Tenant
from app.services.certificates import certificates_of_site

# ``issuer`` filter value for self-signed certificates (subject equals issuer).
SELF_SIGNED = "self_signed"
_HEX_SEARCH = re.compile(r"[0-9a-f]{2,}")
_HEX_SEPARATORS = re.compile(r"[\s:]")


class Sort(StrEnum):
    # Fewest days left first; certificates without a version last.
    DAYS = "days"
    NAME = "name"


@dataclass(frozen=True)
class ListFilter:
    tenant_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    # Name, subject, SAN value, serial number or SHA-256 fingerprint of the current version.
    q: str | None = None
    tag: str | None = None
    expires_before: datetime | None = None
    expires_after: datetime | None = None
    # Issuer DN of the current version, or SELF_SIGNED.
    issuer: str | None = None
    # SHA-256 fingerprint (lowercase hex) of an intermediate in the current version's chain.
    intermediate: str | None = None
    statuses: frozenset[ExpiryStatus] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Expiry:
    """What the list shows next to a certificate (``CertificateOut``)."""

    days_remaining: int | None
    threshold_days: int
    urgent_days: int
    status: ExpiryStatus
    version_count: int
    pending_csr: bool


@dataclass(frozen=True)
class _Columns:
    days: ColumnElement[Any]
    threshold: ColumnElement[Any]
    urgent: ColumnElement[Any]
    status: ColumnElement[Any]


def _columns(now: datetime) -> _Columns:
    left = CertVersion.not_after - literal(now, DateTime(timezone=True))
    days = cast(func.floor(func.extract("epoch", left) / SECONDS_PER_DAY), Integer)
    threshold = func.coalesce(Certificate.expiry_notify_days, Tenant.expiry_threshold_days)
    status = case(
        (CertVersion.id.is_(None), ExpiryStatus.NO_VERSION.value),
        (days < 0, ExpiryStatus.EXPIRED.value),
        (days <= Tenant.expiry_urgent_days, ExpiryStatus.URGENT.value),
        (days <= threshold, ExpiryStatus.SOON.value),
        else_=ExpiryStatus.VALID.value,
    )
    return _Columns(
        days=days, threshold=threshold, urgent=Tenant.expiry_urgent_days.expression, status=status
    )


def _joined(query: Select[Any]) -> Select[Any]:
    return (
        query.select_from(Certificate)
        .join(Tenant, Tenant.id == Certificate.tenant_id)
        .outerjoin(CertVersion, CertVersion.id == Certificate.current_version_id)
    )


def _self_signed() -> ColumnElement[bool]:
    return CertVersion.subject_dn == CertVersion.issuer_dn


def _search(q: str) -> ColumnElement[bool]:
    san = (
        func.jsonb_array_elements(CertVersion.san)
        .table_valued(column("value", JSONB))
        .render_derived(name="san_entry")
    )
    clauses: list[ColumnElement[bool]] = [
        Certificate.name.icontains(q, autoescape=True),
        CertVersion.subject_dn.icontains(q, autoescape=True),
        exists(
            select(literal(1))
            .select_from(san)
            .where(san.c.value["value"].astext.icontains(q, autoescape=True))
        ),
    ]
    hex_q = _HEX_SEPARATORS.sub("", q).lower()
    if _HEX_SEARCH.fullmatch(hex_q):
        clauses.append(CertVersion.fingerprint_sha256.contains(hex_q))
        # Serial numbers are stored without leading zeros.
        clauses.append(CertVersion.serial_number.contains(hex_q.lstrip("0") or "0"))
    return or_(*clauses)


def _has_intermediate(fp: str) -> ColumnElement[bool]:
    chain = (
        func.unnest(CertVersion.chain_der)
        .table_valued(column("der", LargeBinary))
        .render_derived(name="chain_cert")
    )
    return exists(
        select(literal(1))
        .select_from(chain)
        .where(func.encode(func.sha256(chain.c.der), "hex") == fp)
    )


def _conditions(
    principal: Principal, f: ListFilter, cols: _Columns, *, skip: Collection[str] = ()
) -> list[ColumnElement[bool]]:
    """WHERE clauses for ``f``; ``skip`` leaves out one facet ("status" or "issuer") for the
    counts shown on that facet's own buttons."""
    where: list[ColumnElement[bool]] = [read_filter(principal)]
    if f.tenant_id is not None:
        where.append(Certificate.tenant_id == f.tenant_id)
    if f.site_id is not None:
        where.append(Certificate.id.in_(certificates_of_site(f.site_id)))
    if f.q:
        where.append(_search(f.q))
    if f.tag:
        where.append(Certificate.tags.contains([f.tag]))
    if f.expires_before is not None:
        where.append(CertVersion.not_after < f.expires_before)
    if f.expires_after is not None:
        where.append(CertVersion.not_after >= f.expires_after)
    if f.intermediate is not None:
        where.append(_has_intermediate(f.intermediate))
    if f.issuer is not None and "issuer" not in skip:
        if f.issuer == SELF_SIGNED:
            where.append(_self_signed())
        else:
            where.append(and_(CertVersion.issuer_dn == f.issuer, ~_self_signed()))
    if f.statuses and "status" not in skip:
        where.append(cols.status.in_([s.value for s in f.statuses]))
    return where


def _version_count() -> ColumnElement[int]:
    return (
        select(func.count(CertVersion.id))
        .where(CertVersion.certificate_id == Certificate.id)
        .correlate(Certificate)
        .scalar_subquery()
    )


def _pending_csr() -> ColumnElement[bool]:
    return exists(
        select(CsrRequest.id).where(
            CsrRequest.certificate_id == Certificate.id, CsrRequest.status == CsrStatus.PENDING
        )
    ).correlate(Certificate)


def _expiry(row: Sequence[Any]) -> Expiry:
    days, threshold, urgent, status, count, pending = row
    return Expiry(
        days_remaining=None if days is None else int(days),
        threshold_days=int(threshold),
        urgent_days=int(urgent),
        status=ExpiryStatus(status),
        version_count=int(count),
        pending_csr=bool(pending),
    )


def _extras(cols: _Columns) -> tuple[ColumnElement[Any], ...]:
    return (cols.days, cols.threshold, cols.urgent, cols.status, _version_count(), _pending_csr())


async def page(
    db: AsyncSession,
    principal: Principal,
    f: ListFilter,
    *,
    sort: Sort,
    limit: int,
    offset: int,
    now: datetime | None = None,
) -> tuple[list[tuple[Certificate, CertVersion | None, Expiry]], int]:
    """One page of the list and the total number of matching certificates."""
    cols = _columns(now or datetime.now(UTC))
    where = _conditions(principal, f, cols)
    total = await db.scalar(_joined(select(func.count(Certificate.id))).where(*where)) or 0
    order: list[Any] = [Certificate.name, Certificate.id]
    if sort is Sort.DAYS:
        order.insert(0, cols.days.asc().nulls_last())
    rows = await db.execute(
        _joined(select(Certificate, CertVersion, *_extras(cols)))
        .where(*where)
        .order_by(*order)
        .limit(limit)
        .offset(offset)
    )
    return [(cert, version, _expiry(rest)) for cert, version, *rest in rows], total


def _since(cols: _Columns) -> ColumnElement[datetime]:
    """When the current version entered its status: expired at ``not_after``; urgent once
    fewer than ``urgent_days + 1`` whole days were left (the list counts whole days, floor)."""
    return case(
        (cols.status == ExpiryStatus.EXPIRED.value, CertVersion.not_after),
        else_=CertVersion.not_after - func.make_interval(0, 0, 0, cols.urgent + 1),
    )


@dataclass(frozen=True)
class Attention:
    """Urgent and expired certificates for the notification bell (UI v2 WP-5)."""

    rows: list[tuple[Certificate, CertVersion, Expiry, datetime]]
    total: int
    # How many entered their status after ``seen_at`` (all of them without ``seen_at``).
    unread: int


async def attention(
    db: AsyncSession,
    principal: Principal,
    *,
    limit: int,
    seen_at: datetime | None,
    now: datetime | None = None,
) -> Attention:
    """Urgent and expired certificates in the caller's scope, newest status change first."""
    cols = _columns(now or datetime.now(UTC))
    f = ListFilter(statuses=frozenset({ExpiryStatus.URGENT, ExpiryStatus.EXPIRED}))
    where = _conditions(principal, f, cols)
    since = _since(cols)
    total = await db.scalar(_joined(select(func.count(Certificate.id))).where(*where)) or 0
    unread = total
    if seen_at is not None:
        unread = (
            await db.scalar(
                _joined(select(func.count(Certificate.id))).where(
                    *where, since > literal(seen_at, DateTime(timezone=True))
                )
            )
            or 0
        )
    rows = await db.execute(
        _joined(select(Certificate, CertVersion, *_extras(cols), since))
        .where(*where)
        .order_by(since.desc(), Certificate.name, Certificate.id)
        .limit(limit)
    )
    return Attention(
        rows=[(cert, version, _expiry(rest[:-1]), rest[-1]) for cert, version, *rest in rows],
        total=total,
        unread=unread,
    )


async def expiry_of(
    db: AsyncSession, certificate_id: uuid.UUID, now: datetime | None = None
) -> Expiry:
    """The list columns of one certificate the caller was already allowed to read."""
    cols = _columns(now or datetime.now(UTC))
    row = (
        await db.execute(_joined(select(*_extras(cols))).where(Certificate.id == certificate_id))
    ).one()
    return _expiry(row)


async def status_counts(
    db: AsyncSession, principal: Principal, f: ListFilter, now: datetime | None = None
) -> dict[ExpiryStatus, int]:
    """Certificates per expiry status under ``f`` (its status filter is ignored)."""
    cols = _columns(now or datetime.now(UTC))
    inner = (
        _joined(select(cols.status.label("status")))
        .where(*_conditions(principal, f, cols, skip=("status",)))
        .subquery()
    )
    rows = await db.execute(select(inner.c.status, func.count()).group_by(inner.c.status))
    counts = dict.fromkeys(ExpiryStatus, 0)
    for value, count in rows:
        counts[ExpiryStatus(value)] = count
    return counts


async def issuer_counts(
    db: AsyncSession, principal: Principal, f: ListFilter, now: datetime | None = None
) -> list[tuple[str | None, int]]:
    """Certificates per issuer of the current version under ``f`` (its issuer filter is
    ignored). ``None`` is the self-signed row; certificates without a version are left out."""
    cols = _columns(now or datetime.now(UTC))
    issuer = case((_self_signed(), None), else_=CertVersion.issuer_dn)
    inner = (
        _joined(select(issuer.label("issuer")))
        .where(CertVersion.id.is_not(None), *_conditions(principal, f, cols, skip=("issuer",)))
        .subquery()
    )
    count = func.count().label("n")
    rows = await db.execute(
        select(inner.c.issuer, count)
        .group_by(inner.c.issuer)
        .order_by(count.desc(), inner.c.issuer.asc().nulls_first())
    )
    return [(value, n) for value, n in rows]
