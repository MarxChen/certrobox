"""Push target and certificate names beside an audit record (WP-7 follow-up, 2026-12-09).

The audit page and the CSV export show which device (push target) and which certificate a
record is about, so a reader does not have to open ``details``. Both are derived when reading,
like the tenant and Site names; the hashed record itself is unchanged.

- Push target: ``details["target"]`` (push, binding and cleanup records), or
  ``details["name"]`` on a record about a target.
- Certificate: ``details["certificate"]`` when the record names it, else the current name of
  ``details["certificate_id"]`` (or of the record's own object, for a certificate record).
  A certificate is looked up only within the record's tenant, so a record never shows the name
  of another tenant's certificate.
"""

import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, Certificate

TARGET_OBJECT = "target"
CERTIFICATE_OBJECT = "certificate"

CertificateNames = Mapping[tuple[uuid.UUID, uuid.UUID], str]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _uuid(value: Any) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


def target_name(row: AuditLog) -> str | None:
    details = row.details or {}
    name = _text(details.get("target"))
    if name is None and row.object_type == TARGET_OBJECT:
        name = _text(details.get("name"))
    return name


def _certificate_ref(row: AuditLog) -> uuid.UUID | None:
    if row.tenant_id is None:
        return None
    ref = _uuid((row.details or {}).get("certificate_id"))
    if ref is None and row.object_type == CERTIFICATE_OBJECT:
        ref = _uuid(row.object_id)
    return ref


async def certificate_names(db: AsyncSession, rows: Iterable[AuditLog]) -> CertificateNames:
    """Current names of the certificates the rows refer to, keyed by (tenant, certificate)."""
    ids = {ref for row in rows if (ref := _certificate_ref(row)) is not None}
    if not ids:
        return {}
    result = await db.execute(
        select(Certificate.tenant_id, Certificate.id, Certificate.name).where(
            Certificate.id.in_(ids)
        )
    )
    return {(tenant_id, cert_id): name for tenant_id, cert_id, name in result.all()}


def certificate_name(row: AuditLog, names: CertificateNames) -> str | None:
    named = _text((row.details or {}).get("certificate"))
    if named is not None:
        return named
    ref = _certificate_ref(row)
    if ref is None or row.tenant_id is None:
        return None
    return names.get((row.tenant_id, ref))
