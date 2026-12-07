"""Inspection requests (M3 WP-4): targets, scope, results.

* Targets (02 §5.1): one target per input line; ``*.example.com`` stands for the configured
  subdomains (system setting ``inspection_wildcard_subdomains``). At most ``MAX_LINES`` lines and
  ``MAX_TARGETS`` targets after expansion (M3-Q18).
* Who may inspect what (M3-Q04 A, 2026-12-07): with platform scope, any target (the worker's
  address guard still refuses the platform itself, metadata and the Docker range). Otherwise
  only host names covered by a DNS name in the SAN of a certificate the caller can see in the
  chosen tenant (and Site), any version, wildcards matched as for TLS; IP targets only when an IP
  SAN lists them. ``name@address`` (checking a site before its address goes live) is allowed
  when the name is, with any address, private ones included (changed by the project owner
  2026-12-07 for WP-6b; the address guard above still applies).
* Results are owned by a tenant and optionally a Site; ``tenant_id`` NULL is a platform-level
  inspection, visible with platform scope only (M3-Q15).
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.scope import read_filter as cert_read_filter
from app.checker.hostname import dns_matches
from app.models import (
    Certificate,
    CertificateSite,
    CertVersion,
    InspectionStatus,
    ProbeResultRecord,
    Site,
    Tenant,
)
from app.probe.target import DEFAULT_PORT, Target, TargetError, parse_target

P = Permission

MAX_LINES = 20
MAX_TARGETS = 50
# Unfinished inspections one account may have at a time.
MAX_OUTSTANDING = 50
# A queued or running row older than this is shown as failed: its job was lost (a worker
# restart) or expired before a worker took it. Queued jobs expire at the same age.
LOST_AFTER = timedelta(minutes=10)
LOST = "inspection_lost"
# Expiry warning threshold of platform-level inspections (the tenants' default).
DEFAULT_EXPIRING_DAYS = 30

UNFINISHED = (InspectionStatus.QUEUED, InspectionStatus.RUNNING)


class InspectionInputError(ValueError):
    """``code`` is the API error code; ``lines`` the 1-based input lines it concerns."""

    def __init__(self, code: str, lines: Sequence[int] = ()) -> None:
        super().__init__(code)
        self.code = code
        self.lines = list(lines)


class ScopeError(Exception):
    """``status`` 403 / 404 / 422 and an error code for the API."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


# --- targets ---------------------------------------------------------------------------------


def target_text(target: Target) -> str:
    """The canonical text of a target; ``parse_target`` reads it back unchanged."""
    port = "" if target.port == DEFAULT_PORT else f":{target.port}"
    if target.ip is not None:
        address = f"[{target.ip}]" if target.ip.version == 6 else str(target.ip)
        return f"{target.host}@{address}{port}"
    host = f"[{target.host}]" if ":" in target.host else target.host
    return f"{host}{port}"


def _wildcard(line: str) -> str | None:
    """The part after ``*.`` of a wildcard line (a pasted ``https://`` is ignored)."""
    text = line.strip()
    if text.lower().startswith("https://"):
        text = text[len("https://") :]
    return text[2:] if text.startswith("*.") else None


def expand_targets(lines: Sequence[str], subdomains: Sequence[str]) -> list[Target]:
    """Parse the input lines into targets, wildcards expanded, duplicates dropped (first kept).
    Raises InspectionInputError."""
    wanted = [(n, line) for n, line in enumerate(lines, 1) if line.strip()]
    if not wanted:
        raise InspectionInputError("no_targets")
    if len(wanted) > MAX_LINES:
        raise InspectionInputError("too_many_lines")
    targets: dict[str, Target] = {}
    bad: list[int] = []
    for number, line in wanted:
        base = _wildcard(line)
        try:
            if base is None:
                found = [parse_target(line)]
            else:
                parsed = parse_target(base)
                # "*.com" or "*.192.0.2.1" are not names under a domain.
                if parsed.ip is not None or parsed.host_ip is not None or "." not in parsed.host:
                    raise TargetError
                found = [
                    parse_target(target_text(Target(f"{sub}.{parsed.host}", parsed.port)))
                    for sub in subdomains
                ]
        except TargetError:
            bad.append(number)
            continue
        for target in found:
            targets.setdefault(target_text(target), target)
    if bad:
        raise InspectionInputError("invalid_target", bad)
    if len(targets) > MAX_TARGETS:
        raise InspectionInputError("too_many_targets")
    return list(targets.values())


# --- scope -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Owner:
    """Who a new result belongs to."""

    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None


async def resolve_owner(
    db: AsyncSession,
    principal: Principal,
    tenant_id: uuid.UUID | None,
    site_id: uuid.UUID | None,
) -> Owner:
    """The tenant and Site a new inspection belongs to. Raises ScopeError."""
    perm = P.INSPECT_RUN
    if principal.is_platform_for(perm):
        if tenant_id is None:
            if site_id is not None:
                raise ScopeError(422, "tenant_required")
            return Owner(None, None)
        if await db.get(Tenant, tenant_id) is None:
            raise ScopeError(404, "not_found")
        if site_id is not None and not await _site_of(db, tenant_id, site_id):
            raise ScopeError(422, "unknown_site")
        return Owner(tenant_id, site_id)

    tenants = principal.tenant_ids_for(perm)
    if not tenants:
        raise ScopeError(403, "forbidden")
    if tenant_id is None:
        if len(tenants) != 1:
            raise ScopeError(422, "tenant_required")
        tenant_id = next(iter(tenants))
    elif tenant_id not in tenants:
        raise ScopeError(404, "not_found")

    if tenant_id in principal.tenant_wide_ids_for(perm):
        if site_id is not None and not await _site_of(db, tenant_id, site_id):
            raise ScopeError(422, "unknown_site")
        return Owner(tenant_id, site_id)
    # Site assignments only: the inspection belongs to one of the caller's Sites.
    mine = {
        g.site_id
        for g in principal.grants
        if g.allows(perm) and g.tenant_id == tenant_id and g.site_id is not None
    }
    if site_id is None:
        if len(mine) != 1:
            raise ScopeError(422, "site_required")
        site_id = next(iter(mine))
    elif site_id not in mine:
        raise ScopeError(404, "not_found")
    return Owner(tenant_id, site_id)


async def _site_of(db: AsyncSession, tenant_id: uuid.UUID, site_id: uuid.UUID) -> bool:
    found = await db.scalar(select(Site.id).where(Site.id == site_id, Site.tenant_id == tenant_id))
    return found is not None


@dataclass(frozen=True)
class AllowedNames:
    dns: tuple[str, ...]
    ips: frozenset[str]

    def allows(self, target: Target) -> bool:
        # ``name@ip`` (pre-go-live checks): the name decides and any address is accepted
        # (M3-Q04 as changed 2026-12-07); the worker's address guard still applies.
        if target.host_ip is not None:
            return str(target.host_ip) in self.ips
        return any(dns_matches(pattern, target.host) for pattern in self.dns)


async def allowed_names(db: AsyncSession, principal: Principal, owner: Owner) -> AllowedNames:
    """SAN names of the certificates (any version) the caller can see for this owner."""
    if owner.tenant_id is None:
        return AllowedNames((), frozenset())
    conditions: list[ColumnElement[bool]] = [
        cert_read_filter(principal, P.INSPECT_RUN),
        Certificate.tenant_id == owner.tenant_id,
    ]
    if owner.site_id is not None:
        linked = exists(
            select(CertificateSite.certificate_id).where(
                CertificateSite.certificate_id == Certificate.id,
                CertificateSite.site_id == owner.site_id,
            )
        )
        shared = ~exists(
            select(CertificateSite.certificate_id).where(
                CertificateSite.certificate_id == Certificate.id
            )
        )
        conditions.append(or_(linked, shared))
    rows = await db.scalars(
        select(CertVersion.san)
        .join(Certificate, Certificate.id == CertVersion.certificate_id)
        .where(and_(*conditions))
    )
    dns: dict[str, None] = {}
    ips: set[str] = set()
    for san in rows:
        for entry in san:
            value = str(entry.get("value", "")).lower()
            if entry.get("type") == "dns" and value:
                dns.setdefault(value, None)
            elif entry.get("type") == "ip" and value:
                ips.add(value)
    return AllowedNames(tuple(dns), frozenset(ips))


async def outside_scope(
    db: AsyncSession, principal: Principal, owner: Owner, targets: Sequence[Target]
) -> list[str]:
    """The targets the caller may not inspect (none with platform scope)."""
    if principal.is_platform_for(P.INSPECT_RUN):
        return []
    names = await allowed_names(db, principal, owner)
    return [target_text(t) for t in targets if not names.allows(t)]


def result_filter(principal: Principal) -> ColumnElement[bool]:
    """Results the caller may read (``inspect.read``); platform-level rows need platform scope."""
    return principal.site_filter(
        P.INSPECT_READ, ProbeResultRecord.tenant_id, ProbeResultRecord.site_id
    )


# --- rows ------------------------------------------------------------------------------------


def is_lost(row: ProbeResultRecord, now: datetime) -> bool:
    if row.status == InspectionStatus.QUEUED:
        return row.created_at < now - LOST_AFTER
    if row.status == InspectionStatus.RUNNING:
        return (row.started_at or row.created_at) < now - LOST_AFTER
    return False


def shown_status(row: ProbeResultRecord, now: datetime) -> tuple[InspectionStatus, str | None]:
    """Status and error code as shown: a lost job reads as failed."""
    if is_lost(row, now):
        return InspectionStatus.FAILED, LOST
    return row.status, row.error_code


async def outstanding(db: AsyncSession, user_id: uuid.UUID, now: datetime) -> int:
    count = await db.scalar(
        select(func.count())
        .select_from(ProbeResultRecord)
        .where(
            ProbeResultRecord.created_by == user_id,
            ProbeResultRecord.status.in_(UNFINISHED),
            ProbeResultRecord.created_at >= now - LOST_AFTER,
        )
    )
    return int(count or 0)


async def expiring_days(db: AsyncSession, tenant_id: uuid.UUID | None) -> int:
    if tenant_id is None:
        return DEFAULT_EXPIRING_DAYS
    days = await db.scalar(select(Tenant.expiry_threshold_days).where(Tenant.id == tenant_id))
    return DEFAULT_EXPIRING_DAYS if days is None else int(days)
