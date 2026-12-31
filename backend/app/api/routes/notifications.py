"""Notification bell (UI v2 WP-5, V2-Q6 A): read-only lists built from existing data, until
the M7 notification centre replaces them with incidents.

- Push: jobs of the last ``PUSH_DAYS`` days that need a look (failed, rejected, rolled back,
  rollback failed, unconfirmed; W5-Q4 A), through the push history's Site filter.
- Expiry: urgent and expired certificates through ``read_filter``, newest status change first.
- Pins: targets whose changed management certificate a job pinned by itself in the last
  ``PUSH_DAYS`` days (M5 WP-4t, T-11), through the targets' Site filter.

"Unread" counts the items newer than the caller's ``notifications_seen_at`` preference, which
``POST /seen`` sets to the server's time. Preferences are personal display state, the approved
M1e exception, and reads are not audited (M1a); neither writes an audit record.
"""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from sqlalchemy import func, select

from app.agent.protocol import Outcome
from app.api.deps import DB, CurrentPrincipal, forbidden
from app.api.notification_schemas import (
    ExpiryNotice,
    ExpiryNotices,
    Notifications,
    NotificationsSeen,
    PinNotice,
    PinNotices,
    PushNotices,
)
from app.api.routes.push import _outs
from app.api.routes.push import _readable as push_readable
from app.api.schemas import UserPreferences
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.models.push import PushJob
from app.models.target import Target
from app.services import cert_list

router = APIRouter(prefix="/api/notifications", tags=["notifications"])

# Items per group in the drop-down.
NOTICE_LIMIT = 10
# Push results older than this are left out (DS NotificationBell).
PUSH_DAYS = 7
# Results that need a person to look (W5-Q4 A adds unconfirmed to DS's three kinds).
PUSH_OUTCOMES = (
    Outcome.FAILED_UNCHANGED,
    Outcome.FAILED_NOT_ROLLED_BACK,
    Outcome.REJECTED,
    Outcome.ROLLED_BACK,
    Outcome.ROLLBACK_FAILED,
    Outcome.UNCONFIRMED,
    # M5 WP-4m: some of the servers do not present the new certificate.
    Outcome.PARTLY_CONFIRMED,
)


def _require_read(principal: Principal) -> None:
    if Permission.CERT_READ not in principal.permissions():
        raise forbidden()


async def _push(
    db: DB, principal: Principal, seen_at: datetime | None, now: datetime
) -> PushNotices:
    where = (
        push_readable(principal),
        PushJob.outcome.in_(PUSH_OUTCOMES),
        PushJob.finished_at >= now - timedelta(days=PUSH_DAYS),
    )
    total = await db.scalar(select(func.count(PushJob.id)).where(*where)) or 0
    unread = total
    if seen_at is not None:
        unread = (
            await db.scalar(
                select(func.count(PushJob.id)).where(*where, PushJob.finished_at > seen_at)
            )
            or 0
        )
    jobs = list(
        await db.scalars(
            select(PushJob)
            .where(*where)
            .order_by(PushJob.finished_at.desc(), PushJob.id.desc())
            .limit(NOTICE_LIMIT)
        )
    )
    return PushNotices(items=await _outs(db, jobs), total=total, unread=unread)


async def _expiry(
    db: DB, principal: Principal, seen_at: datetime | None, now: datetime
) -> ExpiryNotices:
    found = await cert_list.attention(db, principal, limit=NOTICE_LIMIT, seen_at=seen_at, now=now)
    return ExpiryNotices(
        items=[
            ExpiryNotice(
                certificate_id=cert.id,
                name=cert.name,
                expiry_status=expiry.status,
                days_remaining=expiry.days_remaining,
                not_after=version.not_after,
                since=since,
            )
            for cert, version, expiry, since in found.rows
        ],
        total=found.total,
        unread=found.unread,
    )


async def _pins(
    db: DB, principal: Principal, seen_at: datetime | None, now: datetime
) -> PinNotices:
    where = (
        principal.site_filter(Permission.CERT_READ, Target.tenant_id, Target.site_id),
        Target.tls_pins_auto_at >= now - timedelta(days=PUSH_DAYS),
    )
    total = await db.scalar(select(func.count(Target.id)).where(*where)) or 0
    unread = total
    if seen_at is not None:
        newer = select(func.count(Target.id)).where(*where, Target.tls_pins_auto_at > seen_at)
        unread = await db.scalar(newer) or 0
    rows = await db.execute(
        select(Target.id, Target.name, Target.kind, Target.tls_pins_auto_at)
        .where(*where)
        .order_by(Target.tls_pins_auto_at.desc(), Target.id.desc())
        .limit(NOTICE_LIMIT)
    )
    return PinNotices(
        items=[
            PinNotice(target_id=target_id, name=name, kind=kind, changed_at=changed_at)
            for target_id, name, kind, changed_at in rows
        ],
        total=total,
        unread=unread,
    )


@router.get("", response_model=Notifications)
async def notifications(principal: CurrentPrincipal, db: DB) -> Notifications:
    _require_read(principal)
    seen_at = UserPreferences.from_stored(principal.user.preferences).notifications_seen_at
    now = datetime.now(UTC)
    return Notifications(
        push=await _push(db, principal, seen_at, now),
        expiry=await _expiry(db, principal, seen_at, now),
        pins=await _pins(db, principal, seen_at, now),
        seen_at=seen_at,
        limit=NOTICE_LIMIT,
        push_days=PUSH_DAYS,
    )


@router.post("/seen", response_model=NotificationsSeen)
async def mark_seen(principal: CurrentPrincipal, db: DB) -> NotificationsSeen:
    """The caller opened the bell: everything up to now counts as read."""
    _require_read(principal)
    user = principal.user
    now = datetime.now(UTC)
    prefs = UserPreferences.from_stored(user.preferences).model_copy(
        update={"notifications_seen_at": now}
    )
    # Assign a new dict so SQLAlchemy sees the JSONB change.
    user.preferences = prefs.model_dump(mode="json")
    await db.commit()
    return NotificationsSeen(seen_at=now)
