"""Request-bound audit helper used by routes.

``Auditor.action`` wraps one auditable action: on success it appends the record in the same
transaction as the change and commits; on any exception it rolls back, writes a failure record
in an independent transaction and re-raises. Either way exactly one record is written.
"""

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.log import SYSTEM_ACTOR, AuditEntry, append, append_independent
from app.auth.principal import Principal
from app.core.context import RequestContext
from app.models import AuditResult, User

_UNSET: Any = object()


@dataclass
class ActionRecord:
    """Mutable fields a route fills in while performing the action."""

    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None = None
    object_type: str | None = None
    object_id: object = None
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Actor:
    user_id: uuid.UUID
    label: str
    tenant_id: uuid.UUID | None

    @classmethod
    def of(cls, user: User) -> "_Actor":
        return cls(user.id, user.username, user.tenant_id)


def failure_reason(exc: BaseException) -> str:
    """An error code safe to store: never the raw exception text (it may echo inputs)."""
    if isinstance(exc, HTTPException):
        detail = exc.detail
        if isinstance(detail, str):
            return detail
        if isinstance(detail, dict) and isinstance(detail.get("code"), str):
            return str(detail["code"])
        return f"http_{exc.status_code}"
    if isinstance(exc, IntegrityError):
        return "integrity_error"
    return f"error:{type(exc).__name__}"


class Auditor:
    def __init__(self, ctx: RequestContext, principal: Principal | None = None) -> None:
        self.ctx = ctx
        # Snapshot plain values now: a rollback in ``action`` expires ORM objects, and reading
        # an expired attribute would need I/O at a point where none is allowed.
        self._actor: _Actor | None = _Actor.of(principal.user) if principal else None

    def entry(
        self,
        action: str,
        result: AuditResult,
        *,
        actor: User | None = None,
        actor_label: str | None = None,
        tenant_id: uuid.UUID | None = _UNSET,
        site_id: uuid.UUID | None = None,
        object_type: str | None = None,
        object_id: object = None,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEntry:
        who = _Actor.of(actor) if actor is not None else self._actor
        label = actor_label or (who.label if who else SYSTEM_ACTOR)
        if tenant_id is _UNSET:
            tenant_id = who.tenant_id if who else None
        return AuditEntry(
            action=action,
            result=result,
            actor_label=label,
            actor_user_id=who.user_id if who else None,
            source_ip=self.ctx.client_ip,
            trace_id=self.ctx.trace_id,
            tenant_id=tenant_id,
            site_id=site_id,
            object_type=object_type,
            object_id=None if object_id is None else str(object_id),
            reason=reason,
            details=details or {},
        )

    async def record(self, db: AsyncSession, action: str, result: AuditResult, **kw: Any) -> None:
        """Append within ``db``'s transaction (the caller commits)."""
        await append(db, self.entry(action, result, **kw))

    async def record_independent(self, action: str, result: AuditResult, **kw: Any) -> None:
        await append_independent(self.ctx.sessionmaker, self.entry(action, result, **kw))

    @asynccontextmanager
    async def action(
        self,
        db: AsyncSession,
        action: str,
        *,
        object_type: str | None = None,
        object_id: object = None,
        tenant_id: uuid.UUID | None = _UNSET,
        site_id: uuid.UUID | None = None,
    ) -> AsyncIterator[ActionRecord]:
        if tenant_id is _UNSET:
            tenant_id = self._actor.tenant_id if self._actor else None
        rec = ActionRecord(
            tenant_id=tenant_id, site_id=site_id, object_type=object_type, object_id=object_id
        )
        try:
            yield rec
            # Surface constraint violations here so they are audited as failures.
            await db.flush()
        except BaseException as exc:
            await db.rollback()
            await self.record_independent(
                action,
                AuditResult.FAILURE,
                tenant_id=rec.tenant_id,
                site_id=rec.site_id,
                object_type=rec.object_type,
                object_id=rec.object_id,
                reason=rec.reason or failure_reason(exc),
                details=rec.details,
            )
            raise
        await self.record(
            db,
            action,
            AuditResult.SUCCESS,
            tenant_id=rec.tenant_id,
            site_id=rec.site_id,
            object_type=rec.object_type,
            object_id=rec.object_id,
            reason=rec.reason,
            details=rec.details,
        )
        await db.commit()
