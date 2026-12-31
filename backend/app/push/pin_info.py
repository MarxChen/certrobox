"""What each pinned management certificate is (M5 WP-2c, approved 2026-12-21).

``target.tls_pins`` holds SHA-256 fingerprints only. ``target.tls_pin_info`` keeps, per
fingerprint, the subject, issuer and expiry the console learned when it saw the certificate:

* ``fetch``: the worker's read of what the management API presents (``POST .../pins/fetch``);
* ``push``: the certificate version a push pinned (same tenant as the job);
* ``auto``: a new certificate a job found and pinned by itself (``app.push.auto_pin``, WP-4t).

The client never supplies this text (P-b). The map is bounded: it holds the current pins and,
after a fetch, that fetch's candidates; every change of the pins drops what is no longer
pinned. A pin with nothing stored is looked up in the caller's readable certificate library of
the target's tenant (``library``, P-c); otherwise it is shown blank. The expiry status uses the
tenant's rule, as in the certificate list, so the table colours expiry dates the same way.
"""

import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principal import Principal
from app.certs.expiry import ExpiryStatus, days_remaining, expiry_status
from app.certs.scope import read_filter
from app.models import Certificate, CertVersion, Target, Tenant

SOURCE_FETCH = "fetch"
SOURCE_PUSH = "push"
SOURCE_AUTO = "auto"
SOURCE_LIBRARY = "library"
_STORED_SOURCES = frozenset({SOURCE_FETCH, SOURCE_PUSH, SOURCE_AUTO})
# Names longer than this are cut: the values come from certificates, not from people.
TEXT_MAX = 1024

# (tenant id, fingerprint) -> entry
Library = dict[tuple[uuid.UUID, str], dict[str, Any]]


def _text(value: str | None) -> str | None:
    return None if value is None else value[:TEXT_MAX]


def entry(
    subject: str | None, issuer: str | None, not_after: datetime | None, source: str
) -> dict[str, Any]:
    """One stored entry (JSON values only)."""
    return {
        "subject": _text(subject),
        "issuer": _text(issuer),
        "not_after": None if not_after is None else not_after.isoformat(),
        "source": source,
    }


def kept(info: Mapping[str, Any] | None, pins: Iterable[str]) -> dict[str, Any]:
    """The entries of ``info`` for fingerprints in ``pins`` (what survives a pin change)."""
    keep = set(pins)
    return {fp: value for fp, value in (info or {}).items() if fp in keep}


def after_fetch(
    info: Mapping[str, Any] | None,
    pins: Iterable[str],
    candidates: Iterable[tuple[str | None, str | None, str | None, datetime | None]],
) -> dict[str, Any]:
    """The map after a fetch: current pins plus what this fetch saw, as
    ``(fingerprint, subject, issuer, not_after)``. A candidate whose certificate could not be
    parsed (no subject and no issuer) adds nothing."""
    result = kept(info, pins)
    for fingerprint, subject, issuer, not_after in candidates:
        if fingerprint is None or (subject is None and issuer is None):
            continue
        result[fingerprint] = entry(subject, issuer, not_after, SOURCE_FETCH)
    return result


@dataclass(frozen=True)
class PinContext:
    """What a response needs beyond the target row: library lookups and, per tenant, the
    expiry rule (threshold days, urgent days) the certificate list uses (Q-27 E2)."""

    found: Library = field(default_factory=dict)
    rules: dict[uuid.UUID, tuple[int, int]] = field(default_factory=dict)
    now: datetime = field(default_factory=lambda: datetime.now(UTC))


async def context(db: AsyncSession, principal: Principal, targets: Sequence[Target]) -> PinContext:
    """Look up the pins of ``targets`` that have nothing stored in each target's own tenant's
    certificate library, limited to certificates the caller may read (never another tenant's,
    P-c), and load the expiry rule of every tenant with pins."""
    missing: dict[uuid.UUID, set[str]] = {}
    tenants: set[uuid.UUID] = set()
    for target in targets:
        stored = target.tls_pin_info or {}
        if target.tls_pins:
            tenants.add(target.tenant_id)
        for fp in target.tls_pins:
            if fp not in stored:
                missing.setdefault(target.tenant_id, set()).add(fp)
    rules: dict[uuid.UUID, tuple[int, int]] = {}
    if tenants:
        result = await db.execute(
            select(Tenant.id, Tenant.expiry_threshold_days, Tenant.expiry_urgent_days).where(
                Tenant.id.in_(tenants)
            )
        )
        rules = {tenant_id: (threshold, urgent) for tenant_id, threshold, urgent in result}
    found: Library = {}
    for tenant_id, fingerprints in missing.items():
        rows = await db.execute(
            select(
                CertVersion.fingerprint_sha256,
                CertVersion.subject_dn,
                CertVersion.issuer_dn,
                CertVersion.not_after,
            )
            .join(Certificate, Certificate.id == CertVersion.certificate_id)
            .where(
                CertVersion.tenant_id == tenant_id,
                Certificate.tenant_id == tenant_id,
                CertVersion.fingerprint_sha256.in_(fingerprints),
                read_filter(principal),
            )
        )
        for fp, subject, issuer, not_after in rows:
            found.setdefault((tenant_id, fp), entry(subject, issuer, not_after, SOURCE_LIBRARY))
    return PinContext(found=found, rules=rules)


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def pin_rows(target: Target, ctx: PinContext | None = None) -> list[dict[str, Any]]:
    """One row per pin, in pin order, for the API (``TargetOut.tls_pin_info``). Without a
    context only the stored information is shown and no expiry status is given."""
    stored = target.tls_pin_info or {}
    rule = None if ctx is None else ctx.rules.get(target.tenant_id)
    rows: list[dict[str, Any]] = []
    for fp in target.tls_pins:
        value = stored.get(fp)
        source: str | None = None
        if isinstance(value, dict) and value.get("source") in _STORED_SOURCES:
            source = value["source"]
        elif ctx is not None and (target.tenant_id, fp) in ctx.found:
            value, source = ctx.found[(target.tenant_id, fp)], SOURCE_LIBRARY
        else:
            value = None
        data = value if isinstance(value, dict) else {}
        not_after = _when(data.get("not_after"))
        status: ExpiryStatus | None = None
        if ctx is not None and rule is not None and not_after is not None:
            status = expiry_status(days_remaining(not_after, ctx.now), *rule)
        rows.append(
            {
                "fingerprint": fp,
                "subject": _str(data.get("subject")),
                "issuer": _str(data.get("issuer")),
                "not_after": not_after,
                "expiry_status": None if status is None else status.value,
                "source": source,
            }
        )
    return rows
