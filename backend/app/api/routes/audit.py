"""Audit log query. Tenant accounts see only their tenant's records; platform scope sees all."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from app.api.deps import DB, CurrentPrincipal, forbidden
from app.api.schemas import AuditLogOut, AuditLogPage
from app.auth.rbac import Permission
from app.models import AuditLog, AuditResult

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get("", response_model=AuditLogPage)
async def list_audit_logs(
    principal: CurrentPrincipal,
    db: DB,
    tenant_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    action: Annotated[str | None, Query(max_length=100)] = None,
    result: AuditResult | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    before_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AuditLogPage:
    perm = Permission.AUDIT_READ
    if not principal.is_platform_for(perm) and not principal.tenant_ids_for(perm):
        raise forbidden()
    query = select(AuditLog).where(principal.tenant_filter(perm, AuditLog.tenant_id))
    if tenant_id is not None:
        query = query.where(AuditLog.tenant_id == tenant_id)
    if actor_user_id is not None:
        query = query.where(AuditLog.actor_user_id == actor_user_id)
    if action:
        query = query.where(AuditLog.action == action)
    if result is not None:
        query = query.where(AuditLog.result == result)
    if since is not None:
        query = query.where(AuditLog.ts >= since)
    if until is not None:
        query = query.where(AuditLog.ts < until)
    if before_id is not None:
        query = query.where(AuditLog.id < before_id)
    rows = list(await db.scalars(query.order_by(AuditLog.id.desc()).limit(limit + 1)))
    more = len(rows) > limit
    items = rows[:limit]
    return AuditLogPage(
        items=[AuditLogOut.model_validate(r) for r in items],
        next_before_id=items[-1].id if more and items else None,
    )
