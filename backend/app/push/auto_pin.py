"""Pinning a changed management certificate without a person (M5 WP-4t, T-8..T-12).

Decided by the project owner on 2026-12-31 ("accept any new certificate automatically"): once a
target has a pin, a job that finds another certificate on the management interface trusts it and
reports it (``ResultMessage.repinned``); the console replaces the pins with it here, audits the
change and shows it in the notification bell. This takes the place of M4 W4-d and WP-7 R-d.

What stays with a person: the first pin of a target (T-9), and the pins after its management
address changed (``Target.tls_pins_hold``), because another device may answer there.

The risk that remains, an impostor on the device's address receiving the credential, is described
in ``docs/connectors/``.
"""

import uuid
from collections.abc import Collection
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import (
    AnyJob,
    CleanupJobMessage,
    DiscoverJobMessage,
    PinRecord,
    RemoveJobMessage,
)
from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.models import AuditResult, Target
from app.push import pin_info

AUDIT_PINS = "target.pins_auto"


def allowed(target: Target) -> bool:
    """Whether a job may trust a new management certificate of ``target`` by itself."""
    return bool(target.tls_pins) and not target.tls_pins_hold


def pins_of(message: AnyJob) -> list[str]:
    """The pins a job was sent with."""
    if isinstance(message, CleanupJobMessage):
        return list(message.cleanup.target.tls_pins)
    if isinstance(message, RemoveJobMessage):
        return list(message.remove.target.tls_pins)
    if isinstance(message, DiscoverJobMessage):
        return list(message.discover.target.tls_pins)
    return list(message.push.target.tls_pins)


async def apply(
    db: AsyncSession,
    target: Target,
    seen: PinRecord,
    sent: Collection[str],
    *,
    now: datetime,
    trace_id: str | None,
    trigger: str,
    job_id: uuid.UUID | None = None,
) -> bool:
    """Pin ``seen`` instead of the target's pins and audit it. ``target`` is locked by the
    caller, who commits. Nothing happens when a person changed the pins or the address while the
    job, sent with the pins ``sent``, was running."""
    old = list(target.tls_pins)
    if not allowed(target) or seen.fingerprint in old or not set(old) <= set(sent):
        return False
    target.tls_pins = [seen.fingerprint]
    target.tls_pin_info = {
        seen.fingerprint: pin_info.entry(
            seen.subject, seen.issuer, seen.not_after, pin_info.SOURCE_AUTO
        )
    }
    target.tls_pins_auto_at = now
    await append(
        db,
        AuditEntry(
            action=AUDIT_PINS,
            result=AuditResult.SUCCESS,
            actor_label=SYSTEM_ACTOR,
            trace_id=trace_id,
            tenant_id=target.tenant_id,
            site_id=target.site_id,
            object_type="target",
            object_id=str(target.id),
            details={
                "name": target.name,
                "tls_pins": {"old": old, "new": [seen.fingerprint]},
                "subject": seen.subject,
                "issuer": seen.issuer,
                "not_after": None if seen.not_after is None else seen.not_after.isoformat(),
                "trigger": trigger,
                "job_id": None if job_id is None else str(job_id),
            },
        ),
    )
    return True
