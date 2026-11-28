"""Shared second half of every login, whatever the primary provider.

Order of checks after the provider has run (the provider always does its expensive check, so
timing is the same whichever check fails):

1. account exists, is active, is not locked;
2. source IP is in the account's trusted list — a rejection here is audited but does **not**
   count towards the lockout, so an outside source cannot lock an account;
3. primary credential result — failures count towards the lockout, whose threshold and duration
   come from the account's effective password policy;
4. TOTP: issue a challenge, or a TOTP-enrolment-only session when TOTP is mandatory
   (require_admin_totp, or the password policy's require_totp for local password logins);
5. password compliance and expiry (local login only): a correct password that breaks the
   effective policy (checked by the local provider while it still has the plaintext), or one
   that has expired, marks the account as having to change it, which restricts the session;
6. create the session and audit.

The client always sees the same generic failure; the reason is only in the audit log.
"""

import uuid
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.auth.mfa import verify_user_code
from app.auth.providers.base import PrimaryAuthOutcome
from app.auth.providers.local import PROVIDER_LOCAL
from app.auth.sessions import IssuedSession, create_session, load_grants, utcnow
from app.auth.tokens import new_token, token_hash
from app.auth.trusted_ip import is_allowed, load_networks
from app.core.context import RequestContext
from app.models import AuditLog, AuditResult, LoginChallenge, User
from app.services.passwords import (
    effective_policy,
    is_expired,
    is_local,
    lockout_rules,
    totp_required_by,
)

ACTION_LOGIN = "auth.login"
ACTION_PRIMARY_OK = "auth.login.primary"
ACTION_LOCKED = "account.locked"
ACTION_PASSWORD_EXPIRED = "password.expired"  # noqa: S105 - an action name, not a secret
ACTION_PASSWORD_NONCOMPLIANT = "password.noncompliant"  # noqa: S105 - an action name
ACTION_TOTP_ENROLLMENT_REQUIRED = "totp.enrollment_required"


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
    extra: dict[str, Any] | None = None,
    tenant_id: uuid.UUID | None = None,
) -> LoginFailedError:
    await auditor.record(
        db,
        ACTION_LOGIN,
        AuditResult.FAILURE,
        actor=user,
        actor_label=label,
        # No account: the external source's tenant, so its auditors see the attempt.
        tenant_id=user.tenant_id if user else tenant_id,
        object_type="user",
        object_id=user.id if user else None,
        reason=reason,
        details={"provider": provider, **(extra or {})},
    )
    await db.commit()
    return LoginFailedError(reason)


async def _count_failure(db: AsyncSession, auditor: Auditor, user: User, provider: str) -> None:
    """Lockout threshold and duration come from the account's effective password policy."""
    rules = await lockout_rules(db, user)
    user.failed_login_count += 1
    if user.failed_login_count >= rules.lockout_max_failures:
        user.locked_until = utcnow() + timedelta(minutes=rules.lockout_minutes)
        user.failed_login_count = 0
        await auditor.record(
            db,
            ACTION_LOCKED,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            reason="too_many_failures",
            details={
                "provider": provider,
                "max_failures": rules.lockout_max_failures,
                "minutes": rules.lockout_minutes,
            },
        )


async def _check_compliance(
    db: AsyncSession,
    auditor: Auditor,
    user: User,
    provider: str,
    violations: tuple[str, ...],
) -> None:
    """A current password that breaks the effective policy must be changed, like an expired one.

    ``violations`` were computed by the local provider from the plaintext, which is gone by
    now. Audited once per password: not again until the password changes.
    """
    if provider != PROVIDER_LOCAL or not is_local(user) or not violations:
        return
    user.must_change_password = True
    already = await db.scalar(
        select(AuditLog.id)
        .where(
            AuditLog.action == ACTION_PASSWORD_NONCOMPLIANT,
            AuditLog.object_type == "user",
            AuditLog.object_id == str(user.id),
            AuditLog.ts >= user.password_changed_at,
        )
        .limit(1)
    )
    if already is None:
        await auditor.record(
            db,
            ACTION_PASSWORD_NONCOMPLIANT,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            reason="password_noncompliant",
            details={"violations": list(violations)},
        )


async def _check_expiry(db: AsyncSession, auditor: Auditor, user: User, provider: str) -> None:
    """An expired local password restricts the new session to changing it (audited once)."""
    if provider != PROVIDER_LOCAL or not is_local(user) or user.must_change_password:
        return
    eff = await effective_policy(db, user)
    if not is_expired(eff, user):
        return
    user.must_change_password = True
    await auditor.record(
        db,
        ACTION_PASSWORD_EXPIRED,
        AuditResult.SUCCESS,
        actor=user,
        object_type="user",
        object_id=user.id,
        reason="password_expired",
        details={
            "policy_id": str(eff.policy.id),
            "max_age_days": eff.rules.max_age_days,
            # Keys containing "password" are masked by the audit log; hence "changed_at".
            "changed_at": user.password_changed_at.isoformat(),
        },
    )


async def _precheck(
    db: AsyncSession,
    ctx: RequestContext,
    auditor: Auditor,
    user: User | None,
    label: str,
    prov: str,
    extra: dict[str, Any] | None = None,
    unknown_reason: str = "unknown_user",
    tenant_id: uuid.UUID | None = None,
) -> User:
    """Steps 1-2. Returns the user or raises; none of these failures touch the counter."""

    async def fail(reason: str, who: User | None) -> LoginFailedError:
        return await _fail(
            db,
            auditor,
            reason,
            user=who,
            label=label,
            provider=prov,
            extra=extra,
            tenant_id=tenant_id,
        )

    if user is None:
        raise await fail(unknown_reason, None)
    if not user.is_active:
        raise await fail("account_disabled", user)
    if user.locked_until is not None and user.locked_until > utcnow():
        raise await fail("account_locked", user)
    if not is_allowed(await load_networks(db, user.id), ctx.client_ip):
        raise await fail("source_ip_not_trusted", user)
    return user


async def complete_primary_auth(
    db: AsyncSession, ctx: RequestContext, outcome: PrimaryAuthOutcome
) -> LoginResult:
    auditor = Auditor(ctx)
    prov = outcome.provider_type
    label = outcome.attempted_identity
    extra = outcome.audit_details
    user = await _precheck(
        db,
        ctx,
        auditor,
        outcome.user,
        label,
        prov,
        extra,
        outcome.unknown_user_reason,
        outcome.audit_tenant_id,
    )

    if not outcome.credential_ok:
        if outcome.count_failure:
            await _count_failure(db, auditor, user, prov)
        reason = outcome.failure_detail or "invalid_credentials"
        raise await _fail(db, auditor, reason, user=user, label=label, provider=prov, extra=extra)

    user.failed_login_count = 0
    user.locked_until = None

    if outcome.local_totp_applies and user.totp_enabled:
        token = new_token()
        db.add(
            LoginChallenge(
                user_id=user.id,
                token_hash=token_hash(token),
                login_provider=prov,
                login_idp_id=outcome.idp_id,
                client_ip=ctx.client_ip,
                password_violations=list(outcome.password_violations),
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
            details={"provider": prov, "next": "totp", **extra},
        )
        await db.commit()
        return LoginResult(LoginStatus.TOTP_REQUIRED, user, challenge_token=token)

    required_by: list[str] = []
    if outcome.local_totp_applies:
        grants = await load_grants(db, user.id)
        required_by = await totp_required_by(
            db,
            user,
            (g.role for g in grants),
            password_login=prov == PROVIDER_LOCAL,
            idp_requires_totp=outcome.idp_requires_totp,
        )
    return await _start_session(
        db,
        ctx,
        auditor,
        user,
        prov,
        totp_verified=False,
        totp_required_by=required_by,
        password_violations=outcome.password_violations,
        idp_id=outcome.idp_id,
        extra=extra,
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
        await _count_failure(db, auditor, user, prov)
        raise await _fail(db, auditor, "invalid_totp", user=user, label=label, provider=prov)

    violations = tuple(challenge.password_violations or ())
    idp_id = challenge.login_idp_id
    await db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))
    user.failed_login_count = 0
    user.locked_until = None
    return await _start_session(
        db,
        ctx,
        auditor,
        user,
        prov,
        totp_verified=True,
        totp_required_by=[],
        password_violations=violations,
        idp_id=idp_id,
        extra={"idp_id": str(idp_id)} if idp_id else None,
    )


async def _start_session(
    db: AsyncSession,
    ctx: RequestContext,
    auditor: Auditor,
    user: User,
    provider: str,
    *,
    totp_verified: bool,
    totp_required_by: list[str],
    password_violations: tuple[str, ...] = (),
    idp_id: uuid.UUID | None = None,
    extra: dict[str, Any] | None = None,
) -> LoginResult:
    """``totp_required_by``: reasons TOTP is mandatory (see ``totp_required_by``); an account
    without TOTP then gets an enrolment-only session. A pending password change comes first
    (``restriction_of``), so the enrolment is audited once it is the step actually pending.
    """
    await _check_compliance(db, auditor, user, provider, password_violations)
    await _check_expiry(db, auditor, user, provider)
    enrollment_only = bool(totp_required_by) and not user.totp_enabled
    issued = await create_session(
        db,
        ctx,
        user,
        provider=provider,
        totp_verified=totp_verified,
        enrollment_only=enrollment_only,
        idp_id=idp_id,
    )
    if enrollment_only and not user.must_change_password:
        await auditor.record(
            db,
            ACTION_TOTP_ENROLLMENT_REQUIRED,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            reason="totp_enrollment_required",
            details={"provider": provider, "required_by": totp_required_by},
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
            **(extra or {}),
        },
    )
    await db.commit()
    # Reports the enrolment only when it is the pending step (a password change comes first).
    status = (
        LoginStatus.TOTP_ENROLLMENT_REQUIRED
        if enrollment_only and not user.must_change_password
        else LoginStatus.OK
    )
    return LoginResult(status, user, issued=issued)
