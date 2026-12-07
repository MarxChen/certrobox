"""Active trust store versions as checker input (M3 WP-3a, app.truststore.anchors)."""

from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.checker import evaluate_certificates
from app.models import TrustPlatform, TrustStoreSource
from app.truststore import anchors
from app.truststore.sources import parse
from app.truststore.store import import_version
from tests import checker_fixtures as c
from tests import truststore_fixtures as t

MOZ = TrustPlatform.MOZILLA


async def _import(db: AsyncSession, *rows: dict[str, str]) -> None:
    parsed = parse(MOZ, t.ccadb_csv(MOZ, list(rows)), max_bytes=8 * 1024 * 1024)
    await import_version(
        db, parsed, source=TrustStoreSource.ONLINE, source_ref="test", created_by=None
    )
    await db.commit()


async def test_active_versions_become_platform_stores(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    p = c.pki()
    issued = c.NOW - timedelta(days=30)
    distrust = (issued - timedelta(days=1)).strftime("%Y.%m.%d")
    async with sessionmaker() as db:
        await _import(
            db, t.ccadb_row(MOZ, p.root.cert, extra={"Distrust for TLS After Date": distrust})
        )
        stores = await anchors.active_stores(db)
        again = await anchors.active_stores(db)
    assert [s.platform for s in stores] == ["mozilla"]
    assert stores[0] is again[0]  # cached per version
    assert stores[0].anchors[0].attrs["Distrust for TLS After Date"] == distrust

    report = evaluate_certificates(
        [p.leaf.cert, p.inter.cert], stores=stores, now=c.NOW, expiring_within_days=None
    )
    mozilla = next(r for r in report.addresses[0].platforms if r.platform == "mozilla")
    assert [r.code for r in mozilla.reasons] == ["distrusted_after_date"]
    assert mozilla.store_version_id == stores[0].version_id
    assert {r.result for r in report.addresses[0].platforms if r.platform != "mozilla"} == {
        "not_checked"
    }
