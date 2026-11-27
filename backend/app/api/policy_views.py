"""Turning password policies into API responses (shared by the policy, user and /me routes)."""

import uuid
from collections.abc import Sequence
from dataclasses import asdict

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import EffectivePasswordPolicy, PasswordPolicyOut, PasswordRules
from app.models import PasswordPolicy, User
from app.services.passwords import (
    effective_policy,
    expiry_reminder,
    floor_check,
    is_local,
    password_expires_at,
    system_default,
)


async def policy_views(
    db: AsyncSession, policies: Sequence[PasswordPolicy]
) -> list[PasswordPolicyOut]:
    floor = await system_default(db)
    counts: dict[uuid.UUID, int] = {}
    if policies:
        rows = await db.execute(
            select(User.password_policy_id, func.count())
            .where(User.password_policy_id.in_([p.id for p in policies]))
            .group_by(User.password_policy_id)
        )
        counts = {pid: n for pid, n in rows.all() if pid is not None}
    return [
        PasswordPolicyOut.model_validate(p).model_copy(
            update={
                "user_count": counts.get(p.id, 0),
                "looser_than_system_default": floor_check(p, floor),
            }
        )
        for p in policies
    ]


async def policy_view(db: AsyncSession, policy: PasswordPolicy) -> PasswordPolicyOut:
    (out,) = await policy_views(db, [policy])
    return out


async def describe_effective(db: AsyncSession, user: User) -> EffectivePasswordPolicy:
    if not is_local(user):
        return EffectivePasswordPolicy(applies=False)
    eff = await effective_policy(db, user)
    return EffectivePasswordPolicy(
        applies=True,
        policy=await policy_view(db, eff.policy),
        source=eff.source,
        rules=PasswordRules(**asdict(eff.rules)),
        password_changed_at=user.password_changed_at,
        password_expires_at=password_expires_at(eff, user),
        password_expiry_reminder=expiry_reminder(eff, user),
    )
