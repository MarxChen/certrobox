"""Shared second half of every login, whatever the primary provider.

Order of checks after the provider has run (the provider always does its expensive check, so
timing is the same whichever check fails):

1. account exists, is active, is not locked;
2. source IP is in the account's trusted list — a rejection here is audited but does **not**
   count towards the lockout, so an outside source cannot lock an account;
3. primary credential result — failures count towards the lockout;
4. TOTP policy: issue a challenge, or a TOTP-enrolment-only session (require_admin_totp);
5. create the session and audit.

The client always sees the same generic failure; the reason is only in the audit log.
"""

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.auth.mfa import verify_user_code
from app.auth.providers.base import PrimaryAuthOutcome
from app.auth.rbac import ADMIN_ROLES
from app.auth.sessions import IssuedSession, create_session, load_grants, utcnow
from app.auth.tokens import new_token, token_hash
from app.auth.trusted_ip import is_allowed, load_networks
from app.core.context import RequestContext
from app.models import AuditResult, LoginChallenge, User
from app.services.system_settings import load_settings

ACTION_LOGIN = "auth.login"
ACTION_PRIMARY_OK = "auth.login.primary"
ACTION_LOCKED = "account.locked"


class LoginStatus(StrEnum):
    OK = "ok"
    TOTP_REQUIRED = "totp_required"
    TOTP_ENROLLMENT_REQUIRED = "totp_enrollment_required"


@dataclass(frozen=True)
class LoginResult:
    status: LoginStatus
    user: User
    issued: IssuedSession | None = None
    challenge_token: str | None = None


class LoginFailedError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def _fail(
    db: AsyncSession,
    auditor: Auditor,
    reason: str,
    *,
    user: User | None,
    label: str,
    provider: str,
) -> LoginFailedError:
    await auditor.record(
        db,
        ACTION_LOGIN,
        AuditResult.FAILURE,
        actor=user,
        actor_label=label,
        object_type="user",
        object_id=user.id if user else None,
        reason=reason,
        details={"provider": provider},
    )
    await db.commit()
    return LoginFailedError(reason)


async def _count_failure(
    db: AsyncSession, ctx: RequestContext, auditor: Auditor, user: User, provider: str
) -> None:
    user.failed_login_count += 1
    if user.failed_login_count >= ctx.settings.login_max_failures:
        user.locked_until = utcnow() + timedelta(minutes=ctx.settings.login_lockout_minutes)
        user.failed_login_count = 0
        await auditor.record(
            db,
            ACTION_LOCKED,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            reason="too_many_failures",
            details={"provider": provider, "minutes": ctx.settings.login_lockout_minutes},
        )


async def _precheck(
    db: AsyncSession,
    ctx: RequestContext,
    auditor: Auditor,
    user: User | None,
    label: str,
    prov: str,
) -> User:
    """Steps 1-2. Returns the user or raises; none of these failures touch the counter."""
    if user is None:
        raise await _fail(db, auditor, "unknown_user", user=None, label=label, provider=prov)
    if not user.is_active:
        raise await _fail(db, auditor, "account_disabled", user=user, label=label, provider=prov)
    if user.locked_until is not None and user.locked_until > utcnow():
        raise await _fail(db, auditor, "account_locked", user=user, label=label, provider=prov)
    if not is_allowed(await load_networks(db, user.id), ctx.client_ip):
        raise await _fail(
            db, auditor, "source_ip_not_trusted", user=user, label=label, provider=prov
        )
    return user


async def complete_primary_auth(
    db: AsyncSession, ctx: RequestContext, outcome: PrimaryAuthOutcome
) -> LoginResult:
    auditor = Auditor(ctx)
    prov = outcome.provider_type
    label = outcome.attempted_identity
    user = await _precheck(db, ctx, auditor, outcome.user, label, prov)

    if not outcome.credential_ok:
        await _count_failure(db, ctx, auditor, user, prov)
        reason = outcome.failure_detail or "invalid_credentials"
        raise await _fail(db, auditor, reason, user=user, label=label, provider=prov)

    user.failed_login_count = 0
    user.locked_until = None

    if outcome.local_totp_applies and user.totp_enabled:
        token = new_token()
        db.add(
            LoginChallenge(
                user_id=user.id,
                token_hash=token_hash(token),
                login_provider=prov,
                client_ip=ctx.client_ip,
                expires_at=utcnow() + timedelta(minutes=ctx.settings.login_challenge_minutes),
            )
        )
        await auditor.record(
            db,
            ACTION_PRIMARY_OK,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            details={"provider": prov, "next": "totp"},
        )
        await db.commit()
        return LoginResult(LoginStatus.TOTP_REQUIRED, user, challenge_token=token)

    grants = await load_grants(db, user.id)
    policy = await load_settings(db)
    enrollment_only = (
        outcome.local_totp_applies
        and policy.require_admin_totp
        and any(g.role in ADMIN_ROLES for g in grants)
    )
    return await _start_session(
        db, ctx, auditor, user, prov, totp_verified=False, enrollment_only=enrollment_only
    )


async def complete_totp_challenge(
    db: AsyncSession, ctx: RequestContext, challenge_token: str, code: str
) -> LoginResult:
    auditor = Auditor(ctx)
    challenge = await db.scalar(
        select(LoginChallenge).where(LoginChallenge.token_hash == token_hash(challenge_token))
    )
    if challenge is None or challenge.expires_at <= utcnow():
        raise await _fail(
            db, auditor, "challenge_invalid", user=None, label="(challenge)", provider="totp"
        )
    prov = challenge.login_provider
    user = await db.get(User, challenge.user_id)
    label = user.username if user else "(challenge)"
    user = await _precheck(db, ctx, auditor, user, label, prov)
    if challenge.client_ip != ctx.client_ip:
        raise await _fail(
            db, auditor, "challenge_ip_mismatch", user=user, label=label, provider=prov
        )
    if not verify_user_code(ctx.vault, user, code):
        await _count_failure(db, ctx, auditor, user, prov)
        raise await _fail(db, auditor, "invalid_totp", user=user, label=label, provider=prov)

    await db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))
    user.failed_login_count = 0
    user.locked_until = None
    return await _start_session(
        db, ctx, auditor, user, prov, totp_verified=True, enrollment_only=False
    )


async def _start_session(
    db: AsyncSession,
    ctx: RequestContext,
    auditor: Auditor,
    user: User,
    provider: str,
    *,
    totp_verified: bool,
    enrollment_only: bool,
) -> LoginResult:
    issued = await create_session(
        db,
        ctx,
        user,
        provider=provider,
        totp_verified=totp_verified,
        enrollment_only=enrollment_only and not user.totp_enabled,
    )
    user.last_login_at = utcnow()
    await auditor.record(
        db,
        ACTION_LOGIN,
        AuditResult.SUCCESS,
        actor=user,
        object_type="user",
        object_id=user.id,
        details={
            "provider": provider,
            "totp": totp_verified,
            "totp_enrollment_only": issued.session.totp_enrollment_only,
        },
    )
    await db.commit()
    status = (
        LoginStatus.TOTP_ENROLLMENT_REQUIRED
        if issued.session.totp_enrollment_only
        else LoginStatus.OK
    )
    return LoginResult(status, user, issued=issued)
