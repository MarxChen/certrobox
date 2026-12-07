"""Trust stores (M3 WP-1): view, update now, upload, switch versions.

Viewing needs ``cert.read`` in any scope (customer accounts included); updating, uploading and
switching need platform-scope ``settings.manage`` (system administrators). Trust stores are
platform-wide data: there is nothing to filter by tenant. Every change is audited, success or
failure; viewing is an ordinary read and is not (decisions M1a).
"""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, Ctx, CurrentPrincipal, forbidden, not_found, unprocessable
from app.api.truststore_schemas import (
    UPLOAD_MAX_BYTES,
    ActiveVersionOut,
    RefreshQueuedOut,
    TrustRootOut,
    TrustStoreImportOut,
    TrustStorePlatformOut,
    TrustStoresOut,
    TrustStoreUpload,
    TrustStoreVersionOut,
)
from app.audit.auditor import Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.isolation import CertParser, ParseFailed, ParserBusy, ParseResourceLimit
from app.egress.client import TRUSTSTORE_EXPIRES_SECONDS
from app.egress.errors import EgressError
from app.models import (
    TrustPlatform,
    TrustRoot,
    TrustStoreEntry,
    TrustStoreSource,
    TrustStoreStatus,
    TrustStoreVersion,
    User,
)
from app.services.system_settings import load_settings
from app.truststore import sources, store
from app.truststore.refresh import SOURCE_URLS

router = APIRouter(prefix="/api/trust-stores", tags=["trust-stores"])

OBJECT_TYPE = "trust_store"
UPLOAD_SOURCE_REF = "upload"


def _can_view(principal: Principal) -> bool:
    return principal.is_platform_for(Permission.CERT_READ) or bool(
        principal.tenant_ids_for(Permission.CERT_READ)
    )


def _can_manage(principal: Principal) -> bool:
    return principal.can_platform(Permission.SETTINGS_MANAGE)


def _pending(row: TrustStoreStatus | None, now: datetime) -> bool:
    if row is None or row.refresh_requested_at is None:
        return False
    if row.last_checked_at is not None and row.last_checked_at >= row.refresh_requested_at:
        return False
    # A job no worker started within its expiry is dropped by the queue.
    return now - row.refresh_requested_at < timedelta(seconds=TRUSTSTORE_EXPIRES_SECONDS)


@router.get("", response_model=TrustStoresOut)
async def list_trust_stores(principal: CurrentPrincipal, db: DB) -> TrustStoresOut:
    if not _can_view(principal):
        raise forbidden()
    settings = await load_settings(db)
    statuses = {row.platform: row for row in await db.scalars(select(TrustStoreStatus))}
    active = {
        v.platform: v
        for v in await db.scalars(
            select(TrustStoreVersion).where(TrustStoreVersion.is_active.is_(True))
        )
    }
    counted = await db.execute(
        select(TrustStoreVersion.platform, func.count()).group_by(TrustStoreVersion.platform)
    )
    counts = {platform: n for platform, n in counted}
    now = datetime.now(UTC)
    platforms = []
    for platform in TrustPlatform:
        row = statuses.get(platform)
        version = active.get(platform)
        platforms.append(
            TrustStorePlatformOut(
                platform=platform,
                source_url=SOURCE_URLS[platform],
                active=None
                if version is None
                else ActiveVersionOut(
                    id=version.id,
                    created_at=version.created_at,
                    source=version.source,
                    root_count=version.root_count,
                ),
                version_count=counts.get(platform, 0),
                refresh_requested_at=row.refresh_requested_at if row else None,
                refresh_pending=_pending(row, now),
                last_checked_at=row.last_checked_at if row else None,
                last_result=row.last_result if row else None,
                last_error_code=row.last_error_code if row else None,
            )
        )
    return TrustStoresOut(
        auto_update=settings.truststore_auto_update,
        max_bytes=settings.truststore_max_bytes,
        upload_max_bytes=min(UPLOAD_MAX_BYTES, settings.truststore_max_bytes),
        can_manage=_can_manage(principal),
        platforms=platforms,
    )


async def _version_out(db: AsyncSession, version: TrustStoreVersion) -> TrustStoreVersionOut:
    creator = await db.get(User, version.created_by) if version.created_by else None
    return TrustStoreVersionOut(
        id=version.id,
        platform=version.platform,
        created_at=version.created_at,
        source=version.source,
        source_ref=version.source_ref,
        root_count=version.root_count,
        skipped_count=version.skipped_count,
        invalid_count=version.invalid_count,
        is_active=version.is_active,
        created_by=creator.username if creator else None,
    )


@router.get("/{platform}/versions", response_model=list[TrustStoreVersionOut])
async def list_versions(
    platform: TrustPlatform, principal: CurrentPrincipal, db: DB
) -> list[TrustStoreVersionOut]:
    if not _can_view(principal):
        raise forbidden()
    versions = await db.scalars(
        select(TrustStoreVersion)
        .where(TrustStoreVersion.platform == platform)
        .order_by(TrustStoreVersion.created_at.desc(), TrustStoreVersion.id.desc())
    )
    return [await _version_out(db, v) for v in versions]


async def _version(
    db: AsyncSession, platform: TrustPlatform, version_id: uuid.UUID
) -> TrustStoreVersion:
    version = await db.get(TrustStoreVersion, version_id)
    if version is None or version.platform != platform:
        raise not_found()
    return version


@router.get("/{platform}/versions/{version_id}/roots", response_model=list[TrustRootOut])
async def list_roots(
    platform: TrustPlatform, version_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[TrustRootOut]:
    if not _can_view(principal):
        raise forbidden()
    version = await _version(db, platform, version_id)
    rows = await db.execute(
        select(TrustRoot, TrustStoreEntry.attrs)
        .join(TrustStoreEntry, TrustStoreEntry.root_id == TrustRoot.id)
        .where(TrustStoreEntry.version_id == version.id)
        .order_by(TrustRoot.subject, TrustRoot.sha256)
    )
    return [
        TrustRootOut(
            sha256=root.sha256,
            subject=root.subject,
            issuer=root.issuer,
            not_before=root.not_before,
            not_after=root.not_after,
            attrs={str(k): str(v) for k, v in (attrs or {}).items()},
        )
        for root, attrs in rows
    ]


@router.post(
    "/{platform}/refresh",
    response_model=RefreshQueuedOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def refresh(
    platform: TrustPlatform, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> RefreshQueuedOut:
    """Queue a download from the platform's fixed source; the worker records the outcome
    (``truststore.update``) under this request's trace id."""
    async with Auditor(ctx, principal).action(
        db, "truststore.refresh", object_type=OBJECT_TYPE, object_id=platform.value, tenant_id=None
    ) as rec:
        rec.details = {"platform": platform.value}
        if not _can_manage(principal):
            raise forbidden()
        # Committed before queueing, so the job's own result is always later than the request.
        async with ctx.sessionmaker() as s:
            await store.mark_requested(s, platform)
            await s.commit()
        try:
            await ctx.egress.enqueue_truststore_refresh(platform, principal.user.id, ctx.trace_id)
        except EgressError as exc:
            async with ctx.sessionmaker() as s:
                await store.clear_requested(s, platform)
                await s.commit()
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None
    return RefreshQueuedOut(queued=True)


def _parser(request: Request) -> CertParser:
    parser: CertParser = request.app.state.resources.cert_parser
    return parser


@router.post("/{platform}/upload", response_model=TrustStoreImportOut)
async def upload(
    platform: TrustPlatform,
    body: TrustStoreUpload,
    request: Request,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> TrustStoreImportOut:
    """Store an uploaded list (offline appliances). Parsed in the isolated parser process."""
    async with Auditor(ctx, principal).action(
        db, "truststore.upload", object_type=OBJECT_TYPE, object_id=platform.value, tenant_id=None
    ) as rec:
        rec.details = {"platform": platform.value, "source": TrustStoreSource.UPLOAD.value}
        if not _can_manage(principal):
            raise forbidden()
        max_bytes = min(UPLOAD_MAX_BYTES, (await load_settings(db)).truststore_max_bytes)
        request_ = sources.ParseRequest(platform, body.content, max_bytes)
        try:
            parsed: sources.ParsedStore | str = await _parser(request).run(
                sources.parse_request, request_
            )
        except ParserBusy:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "import_busy") from None
        except ParseResourceLimit:
            raise unprocessable("truststore_resource_limit") from None
        except ParseFailed:
            raise unprocessable(sources.UNPARSEABLE) from None
        if isinstance(parsed, str):
            raise unprocessable(parsed)
        outcome = await store.import_version(
            db,
            parsed,
            source=TrustStoreSource.UPLOAD,
            source_ref=UPLOAD_SOURCE_REF,
            created_by=principal.user.id,
        )
        rec.details.update(outcome.details())
    return TrustStoreImportOut(
        result=outcome.result,
        version_id=outcome.version_id,
        root_count=outcome.root_count,
        skipped_count=outcome.skipped,
        invalid_count=outcome.invalid,
    )


@router.post("/{platform}/versions/{version_id}/activate", response_model=TrustStoreVersionOut)
async def activate(
    platform: TrustPlatform,
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> TrustStoreVersionOut:
    async with Auditor(ctx, principal).action(
        db,
        "truststore.activate",
        object_type=OBJECT_TYPE,
        object_id=platform.value,
        tenant_id=None,
    ) as rec:
        rec.details = {"platform": platform.value, "version_id": str(version_id)}
        if not _can_manage(principal):
            raise forbidden()
        version = await _version(db, platform, version_id)
        previous = await db.scalar(
            select(TrustStoreVersion.id).where(
                TrustStoreVersion.platform == platform, TrustStoreVersion.is_active.is_(True)
            )
        )
        rec.details["previous_version_id"] = None if previous is None else str(previous)
        await store.activate(db, version)
    await db.refresh(version)
    return await _version_out(db, version)
