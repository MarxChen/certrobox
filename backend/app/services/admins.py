"""Protect the last active system administrator from being disabled, demoted or deleted."""

import uuid

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Role, RoleAssignment, User

# Serialises every change that can reduce the set of active system administrators, so two
# administrators demoting each other concurrently cannot both succeed.
ADMIN_SET_LOCK_KEY = 0x43525802


class LastSystemAdminError(Exception):
    pass


async def lock_admin_set(db: AsyncSession) -> None:
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": ADMIN_SET_LOCK_KEY})


async def is_system_admin(db: AsyncSession, user_id: uuid.UUID) -> bool:
    found = await db.scalar(
        select(RoleAssignment.id).where(
            RoleAssignment.user_id == user_id, RoleAssignment.role == Role.SYSTEM_ADMIN
        )
    )
    return found is not None


async def ensure_not_last_system_admin(db: AsyncSession, user_id: uuid.UUID) -> None:
    """Call before disabling / demoting / deleting ``user_id``, within the same transaction."""
    await lock_admin_set(db)
    if not await is_system_admin(db, user_id):
        return
    others = await db.scalar(
        select(func.count(func.distinct(User.id)))
        .join(RoleAssignment, RoleAssignment.user_id == User.id)
        .where(
            RoleAssignment.role == Role.SYSTEM_ADMIN,
            User.is_active.is_(True),
            User.id != user_id,
        )
    )
    if not others:
        raise LastSystemAdminError
