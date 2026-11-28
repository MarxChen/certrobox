"""Which password policy applies to an account, and setting passwords under it.

Resolution order, most specific first: the account's own ``password_policy_id``, its tenant's
default policy, the system default. Tenant policies never apply looser than the current system
default (``app.auth.password_policy.with_floor``).

External accounts (``account_type = external``, no local password) are not subject to password
policies or enforced TOTP; their lockout (TOTP failures, when the source asks for local TOTP)
uses the system default's lockout rules.
"""

import asyncio
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.password_policy import (
    PolicyRules,
    check_password,
    expires_at,
    in_reminder_window,
    looser_fields,
    with_floor,
)
from app.auth.passwords import hash_password, matches_any
from app.auth.rbac import ADMIN_ROLES
from app.auth.sessions import utcnow
from app.models import AccountType, PasswordHistory, PasswordPolicy, Role, User
from app.services.system_settings import load_settings


class PolicySource(StrEnum):
    USER = "user"
    TENANT_DEFAULT = "tenant_default"
    SYSTEM_DEFAULT = "system_default"


class PasswordPolicyError(Exception):
    """The new password breaks the policy. Carries violation codes only, never the password."""

    def __init__(self, violations: list[str]) -> None:
        super().__init__(",".join(violations))
        self.violations = violations


@dataclass(frozen=True)
class EffectivePolicy:
    policy: PasswordPolicy
    source: PolicySource
    # The rules actually enforced (tenant policies raised to the system default where looser).
    rules: PolicyRules
    # Rules in which the stored tenant policy is looser than the current system default.
    looser_than_system_default: list[str]


async def system_default(db: AsyncSession) -> PasswordPolicy:
    policy = await db.scalar(
        select(PasswordPolicy).where(
            PasswordPolicy.tenant_id.is_(None), PasswordPolicy.is_default.is_(True)
        )
    )
    if policy is None:  # seeded by migration 0003 and can never be removed through the API
        raise RuntimeError("system default password policy is missing")
    return policy


def floor_check(policy: PasswordPolicy, floor: PasswordPolicy) -> list[str]:
    """Looser rules of a tenant policy; system-level policies are not held to the floor."""
    if policy.tenant_id is None:
        return []
    return looser_fields(PolicyRules.from_model(policy), PolicyRules.from_model(floor))


def _effective(
    policy: PasswordPolicy, source: PolicySource, floor: PasswordPolicy
) -> EffectivePolicy:
    rules = PolicyRules.from_model(policy)
    looser = floor_check(policy, floor)
    if looser:
        rules = with_floor(rules, PolicyRules.from_model(floor))
    return EffectivePolicy(policy, source, rules, looser)


async def resolve_policy(
    db: AsyncSession, tenant_id: uuid.UUID | None, policy_id: uuid.UUID | None
) -> EffectivePolicy:
    """Effective policy for an account in ``tenant_id`` with ``policy_id`` assigned (or not)."""
    floor = await system_default(db)
    if policy_id is not None:
        policy = await db.get(PasswordPolicy, policy_id)
        if policy is not None:
            return _effective(policy, PolicySource.USER, floor)
    if tenant_id is not None:
        tenant_default = await db.scalar(
            select(PasswordPolicy).where(
                PasswordPolicy.tenant_id == tenant_id, PasswordPolicy.is_default.is_(True)
            )
        )
        if tenant_default is not None:
            return _effective(tenant_default, PolicySource.TENANT_DEFAULT, floor)
    return _effective(floor, PolicySource.SYSTEM_DEFAULT, floor)


async def effective_policy(db: AsyncSession, user: User) -> EffectivePolicy:
    return await resolve_policy(db, user.tenant_id, user.password_policy_id)


def is_local(user: User) -> bool:
    """A local account (password + TOTP). External accounts are not subject to policies."""
    return user.account_type is AccountType.LOCAL


TOTP_BY_ADMIN_SETTING = "require_admin_totp"
TOTP_BY_PASSWORD_POLICY = "password_policy"  # noqa: S105 - a reason code, not a secret
TOTP_BY_IDP = "idp"


async def totp_required_by(
    db: AsyncSession,
    user: User,
    roles: Iterable[Role],
    *,
    password_login: bool = True,
    idp_requires_totp: bool = False,
) -> list[str]:
    """Why ``user`` must have TOTP enabled (empty when it is optional).

    Local accounts: ``require_admin_totp`` covers the administrator roles; the password
    policy's ``require_totp`` covers password logins. External accounts: the source handles
    MFA, so only the source's own "also require local TOTP" (``idp_requires_totp``) counts.
    """
    if not is_local(user):
        return [TOTP_BY_IDP] if idp_requires_totp else []
    reasons: list[str] = []
    if (await load_settings(db)).require_admin_totp and set(roles) & ADMIN_ROLES:
        reasons.append(TOTP_BY_ADMIN_SETTING)
    if password_login and (await effective_policy(db, user)).rules.require_totp:
        reasons.append(TOTP_BY_PASSWORD_POLICY)
    return reasons


async def lockout_rules(db: AsyncSession, user: User) -> PolicyRules:
    if not is_local(user):
        return PolicyRules.from_model(await system_default(db))
    return (await effective_policy(db, user)).rules


def password_expires_at(eff: EffectivePolicy, user: User) -> datetime | None:
    if not is_local(user):
        return None
    return expires_at(eff.rules, user.password_changed_at)


def is_expired(eff: EffectivePolicy, user: User, now: datetime | None = None) -> bool:
    expiry = password_expires_at(eff, user)
    return expiry is not None and expiry <= (now or utcnow())


def expiry_reminder(eff: EffectivePolicy, user: User, now: datetime | None = None) -> bool:
    if not is_local(user):
        return False
    return in_reminder_window(eff.rules, user.password_changed_at, now or utcnow())


async def _recent_hashes(db: AsyncSession, user_id: uuid.UUID, count: int) -> list[str]:
    if count <= 0:
        return []
    rows = await db.scalars(
        select(PasswordHistory.password_hash)
        .where(PasswordHistory.user_id == user_id)
        .order_by(PasswordHistory.created_at.desc(), PasswordHistory.id.desc())
        .limit(count)
    )
    return list(rows)


async def check_new_password(
    db: AsyncSession,
    rules: PolicyRules,
    password: str,
    username: str,
    user_id: uuid.UUID | None = None,
) -> list[str]:
    violations = check_password(rules, password, username)
    if user_id is not None and not violations and rules.history_count:
        hashes = await _recent_hashes(db, user_id, rules.history_count)
        # argon2 is deliberately slow; keep it off the event loop.
        reused: bool = bool(hashes) and await asyncio.to_thread(matches_any, hashes, password)
        if reused:
            violations.append("password_reused")
    return violations


async def set_password(db: AsyncSession, user: User, password: str, eff: EffectivePolicy) -> None:
    """Check ``password`` against ``eff`` (history included), then store it.

    Raises ``PasswordPolicyError`` without changing anything when it is not acceptable.
    ``user`` must already be flushed (it needs an id for the history).
    """
    violations = await check_new_password(db, eff.rules, password, user.username, user.id)
    if violations:
        raise PasswordPolicyError(violations)
    store_password(user, await asyncio.to_thread(hash_password, password))
    await record_history(db, user, eff.rules.history_count)


def store_password(user: User, password_hash: str) -> None:
    user.password_hash = password_hash
    user.password_changed_at = utcnow()


async def record_history(db: AsyncSession, user: User, keep: int) -> None:
    """Append the current hash and keep only the newest ``keep`` entries."""
    if keep > 0 and user.password_hash is not None:
        db.add(PasswordHistory(user_id=user.id, password_hash=user.password_hash))
        await db.flush()
    keep_ids = (
        select(PasswordHistory.id)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc(), PasswordHistory.id.desc())
        .limit(keep)
    )
    await db.execute(
        delete(PasswordHistory).where(
            PasswordHistory.user_id == user.id, PasswordHistory.id.not_in(keep_ids)
        )
    )
