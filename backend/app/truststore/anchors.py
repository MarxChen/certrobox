"""The platforms' active trust store versions as checker input (M3 WP-3).

Read by the worker before an inspection; the checker itself never reads the database
(M3-Q01). Parsed roots are cached per version id: a version's content never changes, and an
inspection would otherwise parse several hundred certificates each time.
"""

import uuid
import warnings

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.checker.trust import Anchor, PlatformStore
from app.models import TrustRoot, TrustStoreEntry, TrustStoreVersion

# Five platforms, a few versions each over a worker's life.
_CACHE_MAX = 16
_cache: dict[uuid.UUID, PlatformStore] = {}


async def active_stores(db: AsyncSession) -> list[PlatformStore]:
    versions = (
        await db.execute(
            select(TrustStoreVersion.id, TrustStoreVersion.platform).where(
                TrustStoreVersion.is_active.is_(True)
            )
        )
    ).all()
    stores: list[PlatformStore] = []
    for version_id, platform in versions:
        cached = _cache.get(version_id)
        if cached is None:
            cached = await _load(db, version_id, str(platform))
            if len(_cache) >= _CACHE_MAX:
                _cache.clear()
            _cache[version_id] = cached
        stores.append(cached)
    return stores


async def _load(db: AsyncSession, version_id: uuid.UUID, platform: str) -> PlatformStore:
    rows = await db.execute(
        select(TrustRoot.der, TrustStoreEntry.attrs)
        .join(TrustStoreEntry, TrustStoreEntry.root_id == TrustRoot.id)
        .where(TrustStoreEntry.version_id == version_id)
        .order_by(TrustRoot.sha256)
    )
    anchors: list[Anchor] = []
    for der, attrs in rows:
        try:
            with warnings.catch_warnings():
                # Some trusted roots have a zero or negative serial (docs/decisions.md, M3 WP-1).
                warnings.simplefilter("ignore", CryptographyDeprecationWarning)
                cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue  # stored roots were parsed on import; a later library may refuse one
        anchors.append(Anchor(cert=cert, attrs={str(k): str(v) for k, v in attrs.items()}))
    return PlatformStore(platform=platform, anchors=tuple(anchors), version_id=str(version_id))
