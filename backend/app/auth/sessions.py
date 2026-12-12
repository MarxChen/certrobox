"""Server-side sessions: creation, lookup, and revocation."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principal import Grant
from app.auth.tokens import new_token, token_hash
from app.core.context import RequestContext
from app.models import RoleAssignment, Tenant, User, UserSession
from app.services.system_settings import platform_session_idle_minutes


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


IDLE_SOURCE_TENANT = "tenant"
IDLE_SOURCE_PLATFORM = "platform"
EXPIRED_IDLE = "idle_timeout"
EXPIRED_ABSOLUTE = "absolute_timeout"
# last_seen_at is written at most this often (fewer writes), and at least ten times per idle
# period so that short idle settings (down to 1 minute) stay accurate.
LAST_SEEN_RESOLUTION = timedelta(seconds=60)


@dataclass(frozen=True)
class IdleLimit:
    minutes: int
    # IDLE_SOURCE_TENANT (the customer's own value) or IDLE_SOURCE_PLATFORM.
    source: str


@dataclass(frozen=True)
class ActiveSession:
    session: UserSession
    user: User
    idle: IdleLimit


class SessionExpiredError(Exception):
    """The session exists and was not revoked, but its idle or absolute limit has passed."""

    def __init__(self, session: UserSession, user: User, reason: str, idle: IdleLimit) -> None:
        super().__init__(reason)
        self.session = session
        self.user = user
        self.reason = reason
        self.idle = idle


async def idle_limit(db: AsyncSession, tenant_id: uuid.UUID | None) -> IdleLimit:
    """Effective idle logout: the tenant's own value, else the platform default.

    An account belongs to exactly one tenant (or none, for platform accounts), so there is
    never more than one tenant value to choose from.
    """
    if tenant_id is not None:
        own = await db.scalar(select(Tenant.session_idle_minutes).where(Tenant.id == tenant_id))
        if own is not None:
            return IdleLimit(own, IDLE_SOURCE_TENANT)
    return IdleLimit(await platform_session_idle_minutes(db), IDLE_SOURCE_PLATFORM)


def last_seen_resolution(idle: IdleLimit) -> timedelta:
    return min(LAST_SEEN_RESOLUTION, timedelta(minutes=idle.minutes) / 10)


async def find_active_session(db: AsyncSession, token: str) -> ActiveSession | None:
    """The live session for ``token``; None when unknown or revoked.

    Raises SessionExpiredError when the session timed out; the limit in force now applies,
    so a changed setting affects sessions that already exist.
    """
    row = (
        await db.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.token_hash == token_hash(token))
        )
    ).first()
    if row is None:
        return None
    session, user = row[0], row[1]
    if session.revoked_at is not None:
        return None
    idle = await idle_limit(db, user.tenant_id)
    now = utcnow()
    if session.expires_at <= now:
        raise SessionExpiredError(session, user, EXPIRED_ABSOLUTE, idle)
    if session.last_seen_at + timedelta(minutes=idle.minutes) <= now:
        raise SessionExpiredError(session, user, EXPIRED_IDLE, idle)
    return ActiveSession(session, user, idle)


async def touch_session(db: AsyncSession, active: ActiveSession, *, background: bool) -> None:
    """Record activity. Background polling (the page refreshing itself) is not activity."""
    if background:
        return
    now = utcnow()
    session = active.session
    if now - session.last_seen_at >= last_seen_resolution(active.idle):
        session.last_seen_at = now
        await db.commit()


async def revoke_session(db: AsyncSession, session_id: uuid.UUID, reason: str) -> bool:
    """Revoke one session; False when it was already revoked (by a concurrent request)."""
    result = await db.execute(
        update(UserSession)
        .where(UserSession.id == session_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoked_reason=reason)
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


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
