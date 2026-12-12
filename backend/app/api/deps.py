"""FastAPI dependencies: DB session, request context and the authenticated principal.

Every authenticated request re-checks the account's trusted IP list; a mismatch revokes the
session (the user is logged out) and is audited. State-changing requests must carry the CSRF
token that was issued with the session.
"""

from collections.abc import AsyncIterator, Callable, Coroutine
from datetime import timedelta
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.auth.cookies import CSRF_HEADER
from app.auth.principal import Principal
from app.auth.sessions import (
    SessionExpiredError,
    find_active_session,
    load_grants,
    revoke_session,
    touch_session,
    utcnow,
)
from app.auth.tokens import token_matches
from app.auth.trusted_ip import is_allowed, load_networks
from app.core.context import AppResources, RequestContext, get_request_context
from app.models import AccountType, AuditResult, TenantIdp

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Sent by the web UI on requests it makes by itself (polling a running job): such requests
# are still fully checked, but do not count as activity for the idle logout.
BACKGROUND_HEADER = "X-CRX-Background"

RESTRICTION_TOTP_ENROLLMENT = "totp_enrollment_required"
RESTRICTION_PASSWORD_CHANGE = "password_change_required"  # noqa: S105 - a code, not a secret


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    resources: AppResources = request.app.state.resources
    async with resources.sessionmaker() as db:
        yield db


DB = Annotated[AsyncSession, Depends(get_db)]
Ctx = Annotated[RequestContext, Depends(get_request_context)]


def unauthenticated() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "not_authenticated")


async def get_any_principal(request: Request, db: DB, ctx: Ctx) -> Principal:
    """Authenticated principal, including restricted sessions (TOTP enrolment / password change)."""
    token = request.cookies.get(ctx.cookies.session_name)
    if not token:
        raise unauthenticated()
    try:
        active = await find_active_session(db, token)
    except SessionExpiredError as exc:
        await _end_expired(db, ctx, exc)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session_expired") from None
    if active is None:
        raise unauthenticated()
    session, user = active.session, active.user
    if not user.is_active:
        await revoke_session(db, session.id, "account_disabled")
        await db.commit()
        raise unauthenticated()

    if not is_allowed(await load_networks(db, user.id), ctx.client_ip):
        await revoke_session(db, session.id, "source_ip_not_trusted")
        await Auditor(ctx).record(
            db,
            "session.ip_rejected",
            AuditResult.FAILURE,
            actor=user,
            object_type="session",
            object_id=session.id,
            reason="source_ip_not_trusted",
        )
        await db.commit()
        raise unauthenticated()

    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER)
        if not header or not token_matches(header, session.csrf_token_hash):
            await Auditor(ctx).record_independent(
                "security.csrf_rejected",
                AuditResult.FAILURE,
                actor=user,
                object_type="session",
                object_id=session.id,
                reason="csrf_token_mismatch",
                details={"method": request.method, "path": request.url.path},
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "csrf_failed")

    await touch_session(db, active, background=request.headers.get(BACKGROUND_HEADER) == "1")

    return Principal(user=user, session=session, grants=await load_grants(db, user.id))


async def _end_expired(db: AsyncSession, ctx: RequestContext, exc: SessionExpiredError) -> None:
    """Mark the timed-out session revoked and audit it once (concurrent requests race here)."""
    if await revoke_session(db, exc.session.id, exc.reason):
        await Auditor(ctx).record(
            db,
            "session.expired",
            AuditResult.SUCCESS,
            actor=exc.user,
            object_type="session",
            object_id=exc.session.id,
            details={
                "reason": exc.reason,
                "idle_minutes": exc.idle.minutes,
                "idle_source": exc.idle.source,
            },
        )
    await db.commit()


def restriction_of(principal: Principal) -> str | None:
    """The step the session must complete first. A pending password change comes before TOTP
    enrolment: changing the password ends the session, and the next login asks for TOTP.
    External accounts have no local password, so a password change never applies to them."""
    if principal.user.must_change_password and principal.user.account_type is AccountType.LOCAL:
        return RESTRICTION_PASSWORD_CHANGE
    session = principal.session
    if session is not None and session.totp_enrollment_only and not principal.user.totp_enabled:
        return RESTRICTION_TOTP_ENROLLMENT
    return None


async def session_idp_requires_totp(db: AsyncSession, principal: Principal) -> bool:
    """The external source this session signed in through also requires local TOTP."""
    session = principal.session
    if session is None or session.login_idp_id is None:
        return False
    idp = await db.get(TenantIdp, session.login_idp_id)
    return idp is not None and idp.require_totp


AnyPrincipal = Annotated[Principal, Depends(get_any_principal)]


async def get_principal(principal: AnyPrincipal) -> Principal:
    """Fully authenticated principal (no pending TOTP enrolment or password change)."""
    restriction = restriction_of(principal)
    if restriction is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": restriction})
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_principal)]


def require_recent_totp() -> Callable[[Principal, RequestContext], Coroutine[Any, Any, Principal]]:
    """Dependency factory for sensitive actions (private key download, credential view...)."""

    async def dependency(principal: CurrentPrincipal, ctx: Ctx) -> Principal:
        verified = principal.session.totp_verified_at if principal.session else None
        max_age = timedelta(minutes=ctx.settings.reauth_max_age_minutes)
        if verified is None or utcnow() - verified > max_age:
            raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": "reauth_required"})
        return principal

    return dependency


def key_download_reauth_method(principal: Principal, max_age_minutes: int) -> str | None:
    """How ``principal`` re-verified for a private key download, or None if not recently.

    A recent TOTP re-verification always counts. A recent password re-verification counts only
    for a local account that has no TOTP (M2-Q03 C); it never satisfies ``require_recent_totp``.
    The caller checks inside its audited block, so a refusal is written to the audit log.
    """
    session = principal.session
    if session is None:
        return None
    now = utcnow()
    max_age = timedelta(minutes=max_age_minutes)
    if session.totp_verified_at is not None and now - session.totp_verified_at <= max_age:
        return "totp"
    user = principal.user
    password_at = session.password_reauth_at
    if (
        not user.totp_enabled
        and user.account_type is AccountType.LOCAL
        and password_at is not None
        and now - password_at <= max_age
    ):
        return "password"
    return None


def not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "not_found")


def forbidden(code: str = "forbidden") -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, code)


def conflict(code: str) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, code)


def unprocessable(code: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, code)


def password_rejected(violations: list[str]) -> HTTPException:
    """422 listing every broken rule (codes only; the audit log records the code)."""
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        {"code": "password_policy_violation", "violations": violations},
    )


def policy_below_floor(fields: list[str]) -> HTTPException:
    """A tenant administrator tried to use a policy looser than the system default."""
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        {"code": "policy_below_system_default", "fields": fields},
    )
