"""Server-side sessions: creation, lookup, and revocation."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principal import Grant
from app.auth.tokens import new_token, token_hash
from app.core.context import RequestContext
from app.models import RoleAssignment, User, UserSession


@dataclass(frozen=True)
class IssuedSession:
    session: UserSession
    token: str
    csrf_token: str


def utcnow() -> datetime:
    return datetime.now(UTC)


async def create_session(
    db: AsyncSession,
    ctx: RequestContext,
    user: User,
    *,
    provider: str,
    totp_verified: bool,
    enrollment_only: bool = False,
    idp_id: uuid.UUID | None = None,
) -> IssuedSession:
    now = utcnow()
    token, csrf = new_token(), new_token()
    session = UserSession(
        user_id=user.id,
        token_hash=token_hash(token),
        csrf_token_hash=token_hash(csrf),
        totp_enrollment_only=enrollment_only,
        login_provider=provider,
        login_idp_id=idp_id,
        login_ip=ctx.client_ip,
        user_agent=ctx.user_agent,
        last_seen_at=now,
        expires_at=now + timedelta(hours=ctx.settings.session_absolute_hours),
        totp_verified_at=now if totp_verified else None,
    )
    db.add(session)
    await db.flush()
    return IssuedSession(session, token, csrf)


async def find_active_session(
    db: AsyncSession, ctx: RequestContext, token: str
) -> UserSession | None:
    session = await db.scalar(
        select(UserSession).where(UserSession.token_hash == token_hash(token))
    )
    if session is None or session.revoked_at is not None:
        return None
    now = utcnow()
    idle = timedelta(minutes=ctx.settings.session_idle_minutes)
    if session.expires_at <= now or session.last_seen_at + idle <= now:
        return None
    return session


async def revoke_session(db: AsyncSession, session_id: uuid.UUID, reason: str) -> None:
    await db.execute(
        update(UserSession)
        .where(UserSession.id == session_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoked_reason=reason)
    )


async def revoke_user_sessions(db: AsyncSession, user_id: uuid.UUID, reason: str) -> int:
    """Revoke every live session of the account (including the caller's own)."""
    result = await db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoked_reason=reason)
    )
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


async def load_grants(db: AsyncSession, user_id: uuid.UUID) -> tuple[Grant, ...]:
    rows = await db.execute(
        select(RoleAssignment.role, RoleAssignment.tenant_id, RoleAssignment.site_id).where(
            RoleAssignment.user_id == user_id
        )
    )
    return tuple(Grant(role, tenant_id, site_id) for role, tenant_id, site_id in rows)
