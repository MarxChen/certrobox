"""Store parsed trust store lists as versions (M3 WP-1). The caller commits.

- A list whose normalised content equals the platform's latest version is not stored again
  (``unchanged``); the active version stays as it is, so a version an administrator switched
  back to stays active until the published list really changes.
- Otherwise a new version is stored and becomes the platform's only active version.
- Root certificates are stored once (``trust_root``) and shared by every version listing them.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    TrustPlatform,
    TrustRefreshResult,
    TrustRoot,
    TrustStoreEntry,
    TrustStoreSource,
    TrustStoreStatus,
    TrustStoreVersion,
)
from app.models.truststore import ERROR_CODE_MAX, SOURCE_REF_MAX
from app.truststore.sources import ParsedStore


@dataclass(frozen=True)
class ImportResult:
    result: TrustRefreshResult
    version_id: uuid.UUID | None
    root_count: int
    skipped: int
    invalid: int

    def details(self) -> dict[str, object]:
        """For audit records: counts and ids only."""
        return {
            "result": self.result.value,
            "version_id": None if self.version_id is None else str(self.version_id),
            "root_count": self.root_count,
            "skipped_count": self.skipped,
            "invalid_count": self.invalid,
        }


async def latest_version(db: AsyncSession, platform: TrustPlatform) -> TrustStoreVersion | None:
    return await db.scalar(
        select(TrustStoreVersion)
        .where(TrustStoreVersion.platform == platform)
        .order_by(TrustStoreVersion.created_at.desc(), TrustStoreVersion.id.desc())
        .limit(1)
    )


async def import_version(
    db: AsyncSession,
    parsed: ParsedStore,
    *,
    source: TrustStoreSource,
    source_ref: str,
    created_by: uuid.UUID | None,
) -> ImportResult:
    latest = await latest_version(db, parsed.platform)
    if latest is not None and latest.content_sha256 == parsed.content_sha256:
        return ImportResult(
            TrustRefreshResult.UNCHANGED,
            latest.id,
            latest.root_count,
            parsed.skipped,
            parsed.invalid,
        )
    root_ids = await _root_ids(db, parsed)
    await _deactivate(db, parsed.platform)
    version = TrustStoreVersion(
        platform=parsed.platform,
        source=source,
        source_ref=source_ref[:SOURCE_REF_MAX],
        content_sha256=parsed.content_sha256,
        root_count=len(parsed.roots),
        skipped_count=parsed.skipped,
        invalid_count=parsed.invalid,
        is_active=True,
        created_by=created_by,
    )
    db.add(version)
    await db.flush()
    db.add_all(
        TrustStoreEntry(version_id=version.id, root_id=root_ids[root.sha256], attrs=root.attrs)
        for root in parsed.roots
    )
    await db.flush()
    return ImportResult(
        TrustRefreshResult.CREATED, version.id, len(parsed.roots), parsed.skipped, parsed.invalid
    )


async def activate(db: AsyncSession, version: TrustStoreVersion) -> None:
    """Make ``version`` its platform's only active version."""
    await _deactivate(db, version.platform)
    version.is_active = True
    await db.flush()


async def _deactivate(db: AsyncSession, platform: TrustPlatform) -> None:
    await db.execute(
        update(TrustStoreVersion)
        .where(TrustStoreVersion.platform == platform, TrustStoreVersion.is_active.is_(True))
        .values(is_active=False)
    )
    # The partial unique index is checked per statement: flush the change before activating.
    await db.flush()


async def _root_ids(db: AsyncSession, parsed: ParsedStore) -> dict[str, uuid.UUID]:
    rows = [
        {
            "sha256": r.sha256,
            "der": r.der,
            "subject": r.subject,
            "issuer": r.issuer,
            "not_before": r.not_before,
            "not_after": r.not_after,
        }
        for r in parsed.roots
    ]
    await db.execute(
        insert(TrustRoot).values(rows).on_conflict_do_nothing(index_elements=["sha256"])
    )
    found = await db.execute(
        select(TrustRoot.sha256, TrustRoot.id).where(
            TrustRoot.sha256.in_([r.sha256 for r in parsed.roots])
        )
    )
    return {sha: root_id for sha, root_id in found}


async def status_row(db: AsyncSession, platform: TrustPlatform) -> TrustStoreStatus:
    """The platform's status row, created on first use (concurrent creators are fine)."""
    await db.execute(
        insert(TrustStoreStatus)
        .values(platform=platform)
        .on_conflict_do_nothing(index_elements=["platform"])
    )
    row = await db.scalar(select(TrustStoreStatus).where(TrustStoreStatus.platform == platform))
    if row is None:  # pragma: no cover - just inserted or already there
        raise RuntimeError("trust_store_status row missing")
    return row


async def mark_requested(db: AsyncSession, platform: TrustPlatform) -> None:
    row = await status_row(db, platform)
    row.refresh_requested_at = datetime.now(UTC)


async def clear_requested(db: AsyncSession, platform: TrustPlatform) -> None:
    """The request could not be queued: the update is not pending after all."""
    row = await status_row(db, platform)
    row.refresh_requested_at = None


async def mark_checked(
    db: AsyncSession,
    platform: TrustPlatform,
    result: TrustRefreshResult,
    error_code: str | None = None,
) -> None:
    row = await status_row(db, platform)
    row.last_checked_at = datetime.now(UTC)
    row.last_result = result
    row.last_error_code = None if error_code is None else error_code[:ERROR_CODE_MAX]
