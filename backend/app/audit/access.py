"""Access records for the audit log itself: ``audit.read`` (configurable) and ``audit.export``.

``audit.read`` is written when the ``audit_log_read_access`` system setting is on. Paging through
the same result set is recorded once: a read with the same actor and the same filters (ignoring
``before_id`` / ``limit``) within ``READ_DEDUP_WINDOW`` of a previous record is not written again.
The check runs under the audit-chain advisory lock, so concurrent requests on any number of API
instances cannot both write.
"""

import csv
import hashlib
import io
import json
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.audit.log import AUDIT_LOCK_KEY
from app.models import AuditLog, AuditResult

READ_ACTION = "audit.read"
EXPORT_ACTION = "audit.export"
ACCESS_ACTIONS = (READ_ACTION, EXPORT_ACTION)
READ_DEDUP_WINDOW = timedelta(minutes=5)

CSV_COLUMNS = (
    "id",
    "ts",
    "tenant_id",
    "tenant_name",
    "site_id",
    "site_name",
    "actor_user_id",
    "actor_label",
    "source_ip",
    "action",
    # Derived when reading (``app.audit.related``), like the tenant and Site names (2026-12-09).
    "target_name",
    "certificate_name",
    "object_type",
    "object_id",
    "result",
    "reason",
    "trace_id",
    "details",
    "prev_hash",
    "hash",
)
# Spreadsheet applications evaluate cells starting with these characters as formulas.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _now() -> datetime:
    return datetime.now(UTC)


def filter_hash(filters: dict[str, Any]) -> str:
    canonical = json.dumps(filters, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


async def record_audit_read(
    db: AsyncSession, auditor: Auditor, actor_user_id: uuid.UUID, filters: dict[str, Any]
) -> bool:
    """Write a deduplicated ``audit.read`` success record and commit. True when one was written."""
    digest = filter_hash(filters)
    # Same lock as ``append``; held until commit, so check-then-insert is atomic.
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK_KEY})
    recent = await db.scalar(
        select(AuditLog.id)
        .where(
            AuditLog.actor_user_id == actor_user_id,
            AuditLog.action == READ_ACTION,
            AuditLog.result == AuditResult.SUCCESS,
            AuditLog.ts > _now() - READ_DEDUP_WINDOW,
            AuditLog.details["filter_hash"].astext == digest,
        )
        .limit(1)
    )
    if recent is None:
        await auditor.record(
            db,
            READ_ACTION,
            AuditResult.SUCCESS,
            object_type="audit_log",
            details={"filters": filters, "filter_hash": digest},
        )
    await db.commit()
    return recent is None


# --- CSV -------------------------------------------------------------------------------


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    out = str(value)
    if out.startswith(_FORMULA_PREFIXES):
        return "'" + out
    return out


class InvalidColumnsError(ValueError):
    pass


def parse_columns(raw: str | None) -> tuple[str, ...]:
    """Comma-separated, ordered subset of ``CSV_COLUMNS``; all of them when absent."""
    if raw is None:
        return CSV_COLUMNS
    columns = tuple(c.strip() for c in raw.split(","))
    if not columns or any(c not in CSV_COLUMNS for c in columns):
        raise InvalidColumnsError("unknown column")
    if len(set(columns)) != len(columns):
        raise InvalidColumnsError("duplicate column")
    return columns


def csv_row(
    row: AuditLog,
    tenant_name: str | None,
    site_name: str | None,
    columns: tuple[str, ...] = CSV_COLUMNS,
    *,
    target_name: str | None = None,
    certificate_name: str | None = None,
) -> list[str]:
    values: dict[str, object] = {c: getattr(row, c, None) for c in CSV_COLUMNS}
    values["tenant_name"] = tenant_name
    values["site_name"] = site_name
    values["target_name"] = target_name
    values["certificate_name"] = certificate_name
    return [_cell(values[c]) for c in columns]


class CsvBuffer:
    """Accumulates CSV rows and hands out text chunks for a streaming response."""

    def __init__(self) -> None:
        self._buf = io.StringIO()
        self._writer = csv.writer(self._buf, lineterminator="\r\n")

    def write(self, rows: Iterable[list[str]]) -> None:
        self._writer.writerows(rows)

    def size(self) -> int:
        return self._buf.tell()

    def take(self) -> str:
        out = self._buf.getvalue()
        self._buf.seek(0)
        self._buf.truncate()
        return out
