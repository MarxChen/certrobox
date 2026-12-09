"""Audit log query and CSV export.

Tenant accounts see only their tenant's records; Site administrators only their Sites' records
(M4 W2-c: records without a Site, such as logins, are not shown to them); platform scope sees
all. Reading the audit log
is itself audited: exports always (``audit.export``), queries when the ``audit_log_read_access``
setting is on (``audit.read``, see ``app/audit/access.py``). Those access records are hidden from
results unless ``include_access_logs`` is set or ``action`` names one of them.
"""

import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import ColumnElement, Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import DB, Ctx, CurrentPrincipal, forbidden, unprocessable
from app.api.schemas import (
    AuditLogOut,
    AuditLogPage,
    AuditScopes,
    AuditScopeSite,
    AuditScopeTenant,
)
from app.audit.access import (
    ACCESS_ACTIONS,
    EXPORT_ACTION,
    READ_ACTION,
    CsvBuffer,
    InvalidColumnsError,
    csv_row,
    parse_columns,
    record_audit_read,
)
from app.audit.auditor import Auditor, failure_reason
from app.audit.related import certificate_name, certificate_names, target_name
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.models import AuditLog, AuditResult, Site, Tenant
from app.services.system_settings import load_settings

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])

PERM = Permission.AUDIT_READ
_CHUNK_BYTES = 64 * 1024
_STREAM_BATCH = 500

Text100 = Annotated[str | None, Query(max_length=100)]


@dataclass
class AuditFilter:
    """Filters shared by the query and the export (and recorded in their access records)."""

    tenant_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    actor_user_id: uuid.UUID | None = None
    # Prefix of the actor label (username at the time); also finds deleted accounts.
    actor: Annotated[str | None, Query(max_length=150)] = None
    action: Text100 = None
    # Category, e.g. "user." for every user action.
    action_prefix: Text100 = None
    object_type: Annotated[str | None, Query(max_length=50)] = None
    object_id: Text100 = None
    trace_id: Annotated[str | None, Query(max_length=64)] = None
    result: AuditResult | None = None
    since: datetime | None = None
    until: datetime | None = None
    include_access_logs: bool = False

    def as_details(self) -> dict[str, Any]:
        """Set filters as JSON-native values (unset / false ones omitted)."""
        out: dict[str, Any] = {}
        for key, value in asdict(self).items():
            if value is None or value == "" or value is False:
                continue
            if isinstance(value, datetime):
                out[key] = value.isoformat()
            elif isinstance(value, uuid.UUID | StrEnum):
                out[key] = str(value)
            else:
                out[key] = value
        return out

    def conditions(self, principal: Principal) -> list[ColumnElement[bool]]:
        # Site administrators (M4 W2-c) see only records of their Sites; tenant-wide and
        # platform readers are unchanged.
        conds: list[ColumnElement[bool]] = [
            principal.site_filter(PERM, AuditLog.tenant_id, AuditLog.site_id)
        ]
        if self.tenant_id is not None:
            conds.append(AuditLog.tenant_id == self.tenant_id)
        if self.site_id is not None:
            conds.append(AuditLog.site_id == self.site_id)
        if self.actor_user_id is not None:
            conds.append(AuditLog.actor_user_id == self.actor_user_id)
        if self.actor:
            conds.append(AuditLog.actor_label.istartswith(self.actor, autoescape=True))
        if self.action:
            conds.append(AuditLog.action == self.action)
        if self.action_prefix:
            conds.append(AuditLog.action.startswith(self.action_prefix, autoescape=True))
        if self.object_type:
            conds.append(AuditLog.object_type == self.object_type)
        if self.object_id:
            conds.append(AuditLog.object_id == self.object_id)
        if self.trace_id:
            conds.append(AuditLog.trace_id == self.trace_id)
        if self.result is not None:
            conds.append(AuditLog.result == self.result)
        if self.since is not None:
            conds.append(AuditLog.ts >= self.since)
        if self.until is not None:
            conds.append(AuditLog.ts < self.until)
        if not self.include_access_logs and self.action not in ACCESS_ACTIONS:
            conds.append(AuditLog.action.not_in(ACCESS_ACTIONS))
        return conds


Filters = Annotated[AuditFilter, Depends()]


def _can_read(principal: Principal) -> bool:
    return principal.is_platform_for(PERM) or bool(principal.tenant_ids_for(PERM))


def _with_names(conds: Sequence[ColumnElement[bool]]) -> Select[AuditLog, str, str]:
    # Outer joins: audit rows outlive the tenants / sites they mention.
    return (
        select(AuditLog, Tenant.name, Site.name)
        .outerjoin(Tenant, Tenant.id == AuditLog.tenant_id)
        .outerjoin(Site, Site.id == AuditLog.site_id)
        .where(*conds)
    )


@router.get("", response_model=AuditLogPage)
async def list_audit_logs(
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    f: Filters,
    before_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AuditLogPage:
    record_access = (await load_settings(db)).audit_log_read_access
    auditor = Auditor(ctx, principal)
    filters = f.as_details()
    if not _can_read(principal):
        exc = forbidden()
        if record_access:
            await auditor.record_independent(
                READ_ACTION,
                AuditResult.FAILURE,
                object_type="audit_log",
                reason=failure_reason(exc),
                details={"filters": filters},
            )
        raise exc
    if record_access:
        await record_audit_read(db, auditor, principal.user_id, filters)

    conds = f.conditions(principal)
    if before_id is not None:
        conds.append(AuditLog.id < before_id)
    query = _with_names(conds).order_by(AuditLog.id.desc()).limit(limit + 1)
    rows = (await db.execute(query)).all()
    more = len(rows) > limit
    page = rows[:limit]
    certs = await certificate_names(db, (row for row, _, _ in page))
    return AuditLogPage(
        items=[
            AuditLogOut.model_validate(row).model_copy(
                update={
                    "tenant_name": tenant_name,
                    "site_name": site_name,
                    "target_name": target_name(row),
                    "certificate_name": certificate_name(row, certs),
                }
            )
            for row, tenant_name, site_name in page
        ],
        next_before_id=page[-1][0].id if more and page else None,
    )


@router.get("/scopes", response_model=AuditScopes)
async def audit_scopes(principal: CurrentPrincipal, db: DB) -> AuditScopes:
    """Filter options for the audit page; an auditor has no tenant.read / site.read."""
    if not _can_read(principal):
        raise forbidden()
    tenants = await db.execute(
        select(Tenant.id, Tenant.name)
        .where(principal.tenant_filter(PERM, Tenant.id))
        .order_by(Tenant.name)
    )
    sites = await db.execute(
        select(Site.id, Site.tenant_id, Site.name)
        .where(principal.site_filter(PERM, Site.tenant_id, Site.id))
        .order_by(Site.name)
    )
    return AuditScopes(
        platform=principal.is_platform_for(PERM),
        tenants=[AuditScopeTenant(id=i, name=n) for i, n in tenants.all()],
        sites=[AuditScopeSite(id=i, tenant_id=t, name=n) for i, t, n in sites.all()],
    )


async def _stream_csv(
    sessionmaker: async_sessionmaker[AsyncSession],
    conds: Sequence[ColumnElement[bool]],
    columns: tuple[str, ...],
) -> AsyncIterator[str]:
    out = CsvBuffer()
    out.write([list(columns)])
    # BOM so spreadsheet applications detect UTF-8.
    yield "﻿" + out.take()
    async with sessionmaker() as db, sessionmaker() as lookup:
        result = await db.stream(
            _with_names(conds).order_by(AuditLog.id).execution_options(yield_per=_STREAM_BATCH)
        )
        # Certificate names are looked up per batch, on a second session: the first one is busy
        # with the streaming cursor.
        async for batch in result.partitions(_STREAM_BATCH):
            certs = await certificate_names(lookup, (row for row, _, _ in batch))
            for row, tenant_name, site_name in batch:
                out.write(
                    [
                        csv_row(
                            row,
                            tenant_name,
                            site_name,
                            columns,
                            target_name=target_name(row),
                            certificate_name=certificate_name(row, certs),
                        )
                    ]
                )
                if out.size() >= _CHUNK_BYTES:
                    yield out.take()
    rest = out.take()
    if rest:
        yield rest


@router.get("/export.csv")
async def export_audit_logs(
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    f: Filters,
    # Comma-separated, in output order; default: every column (hashes included).
    columns: Annotated[str | None, Query(max_length=1000)] = None,
) -> StreamingResponse:
    """CSV of every matching record, oldest first. Always recorded as ``audit.export``."""
    max_rows = ctx.settings.audit_export_max_rows
    async with Auditor(ctx, principal).action(db, EXPORT_ACTION, object_type="audit_log") as rec:
        rec.details = {"filters": f.as_details()}
        if not _can_read(principal):
            raise forbidden()
        try:
            selected = parse_columns(columns)
        except InvalidColumnsError:
            rec.details["columns"] = columns
            raise unprocessable("invalid_columns") from None
        rec.details["columns"] = list(selected)
        # Freeze the result set: rows written after this point (including this export's own
        # record) are not exported, so the row count recorded below is exact.
        snapshot = await db.scalar(select(func.max(AuditLog.id))) or 0
        conds = [*f.conditions(principal), AuditLog.id <= snapshot]
        count = await db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0
        rec.details["row_count"] = count
        if count > max_rows:
            rec.details["max_rows"] = max_rows
            raise unprocessable("export_too_large")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return StreamingResponse(
        _stream_csv(ctx.sessionmaker, conds, selected),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="crx-audit-{stamp}.csv"',
            "Cache-Control": "no-store",
        },
    )
