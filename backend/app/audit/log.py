"""Append-only, hash-chained audit log.

Each row stores the previous row's hash and ``sha256(prev_hash | canonical JSON of the row)``.
Inserts are serialised with a transaction-level advisory lock, so ids grow in commit order and
the chain has no forks. ``verify_chain`` recomputes every hash.

Nothing secret may be written here: ``details`` is masked by key name before hashing, and
callers pass error *codes* as ``reason``, never raw exception text.
"""

import hashlib
import json
import re
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth.client_ip import IPAddress
from app.models import AuditLog, AuditResult

GENESIS_HASH = "0" * 64
# Arbitrary constant identifying the audit-chain lock ("CRX" + 1).
AUDIT_LOCK_KEY = 0x43525801
SYSTEM_ACTOR = "system"
MASK = "***"

# A details key is masked when any of its "_"/"-"-separated words is one of these.
_SENSITIVE_WORDS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "code",
        "otp",
        "key",
        "credential",
        "credentials",
        "authorization",
        "cookie",
    }
)
_WORD_SPLIT = re.compile(r"[_\-.\s]+")


def _is_sensitive(key: str) -> bool:
    return any(word in _SENSITIVE_WORDS for word in _WORD_SPLIT.split(key.lower()))


def mask_details(value: Any) -> Any:
    """Recursively replace values under sensitive keys; convert to JSON-native types."""
    if isinstance(value, dict):
        return {
            str(k): (MASK if _is_sensitive(str(k)) else mask_details(v)) for k, v in value.items()
        }
    if isinstance(value, list | tuple | set | frozenset):
        return [mask_details(v) for v in value]
    if value is None or isinstance(value, bool | int | str):
        return value
    return str(value)


@dataclass
class AuditEntry:
    action: str
    result: AuditResult
    actor_label: str = SYSTEM_ACTOR
    actor_user_id: uuid.UUID | None = None
    source_ip: IPAddress | None = None
    trace_id: str | None = None
    tenant_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    object_type: str | None = None
    object_id: str | None = None
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def _opt(value: object) -> str | None:
    return None if value is None else str(value)


def _canonical(row: AuditLog) -> bytes:
    payload = {
        "ts": row.ts.astimezone(UTC).isoformat(),
        "tenant_id": _opt(row.tenant_id),
        "site_id": _opt(row.site_id),
        "actor_user_id": _opt(row.actor_user_id),
        "actor_label": row.actor_label,
        "source_ip": _opt(row.source_ip),
        "action": row.action,
        "object_type": row.object_type,
        "object_id": row.object_id,
        "result": str(row.result),
        "reason": row.reason,
        "trace_id": row.trace_id,
        "details": row.details,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_hash(prev_hash: str, row: AuditLog) -> str:
    return hashlib.sha256(prev_hash.encode() + b"|" + _canonical(row)).hexdigest()


async def append(db: AsyncSession, entry: AuditEntry) -> AuditLog:
    """Insert within the caller's transaction; the caller commits."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK_KEY})
    prev = await db.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    row = AuditLog(
        ts=datetime.now(UTC),
        tenant_id=entry.tenant_id,
        site_id=entry.site_id,
        actor_user_id=entry.actor_user_id,
        actor_label=entry.actor_label[:200],
        source_ip=entry.source_ip,
        action=entry.action,
        object_type=entry.object_type,
        object_id=_opt(entry.object_id),
        result=entry.result,
        reason=entry.reason,
        trace_id=entry.trace_id,
        details=mask_details(entry.details),
        prev_hash=prev or GENESIS_HASH,
    )
    row.hash = compute_hash(row.prev_hash, row)
    db.add(row)
    await db.flush()
    return row


async def append_independent(
    sessionmaker: async_sessionmaker[AsyncSession], entry: AuditEntry
) -> None:
    """Write in a separate transaction so the record survives the caller's rollback."""
    async with sessionmaker() as db:
        await append(db, entry)
        await db.commit()


@dataclass
class ChainReport:
    ok: bool
    checked: int
    first_bad_id: int | None = None
    problem: str | None = None


async def _rows(db: AsyncSession) -> AsyncIterator[AuditLog]:
    result = await db.stream_scalars(select(AuditLog).order_by(AuditLog.id))
    async for row in result:
        yield row


async def verify_chain(db: AsyncSession) -> ChainReport:
    prev = GENESIS_HASH
    checked = 0
    async for row in _rows(db):
        if row.prev_hash != prev:
            return ChainReport(False, checked, row.id, "prev_hash mismatch")
        if compute_hash(row.prev_hash, row) != row.hash:
            return ChainReport(False, checked, row.id, "hash mismatch")
        prev = row.hash
        checked += 1
    return ChainReport(True, checked)
