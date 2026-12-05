"""Tenant urgent days (M2 WP-7a, Q-27 E2): default, limits, the CHECK, audit and the migration."""

import asyncio

import pytest
from alembic.config import Config
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from alembic import command
from app.models import AuditResult, Role, Tenant
from tests.conftest import BACKEND_DIR, ClientFactory, PgServer
from tests.helpers import Factory, login


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def test_create_defaults_to_seven_days(root: AsyncClient) -> None:
    body = (await root.post("/api/tenants", json={"name": "Acme"})).json()
    assert (body["expiry_threshold_days"], body["expiry_urgent_days"]) == (30, 7)
    # A threshold below 7 days takes the threshold as the default.
    small = (
        await root.post("/api/tenants", json={"name": "Small", "expiry_threshold_days": 5})
    ).json()
    assert (small["expiry_threshold_days"], small["expiry_urgent_days"]) == (5, 5)
    chosen = await root.post(
        "/api/tenants",
        json={"name": "Chosen", "expiry_threshold_days": 60, "expiry_urgent_days": 14},
    )
    assert chosen.status_code == 201
    assert chosen.json()["expiry_urgent_days"] == 14


async def test_create_rejects_urgent_above_threshold(root: AsyncClient, factory: Factory) -> None:
    response = await root.post(
        "/api/tenants",
        json={"name": "Bad", "expiry_threshold_days": 10, "expiry_urgent_days": 11},
    )
    assert response.status_code == 422
    assert response.json() == {"detail": "urgent_days_above_threshold"}
    failed = await factory.audit("tenant.create")
    assert [r.result for r in failed] == [AuditResult.FAILURE]
    for value in (0, 366):
        response = await root.post(
            "/api/tenants", json={"name": "Range", "expiry_urgent_days": value}
        )
        assert response.status_code == 422


async def test_update_checks_the_resulting_pair(root: AsyncClient, factory: Factory) -> None:
    tenant = (await root.post("/api/tenants", json={"name": "Acme"})).json()
    url = f"/api/tenants/{tenant['id']}"
    # Lowering the threshold below the current urgent days alone is refused.
    response = await root.patch(url, json={"expiry_threshold_days": 5})
    assert response.status_code == 422
    assert response.json() == {"detail": "urgent_days_above_threshold"}
    assert (await root.patch(url, json={"expiry_urgent_days": 31})).status_code == 422
    # Both together are fine; null leaves a value unchanged.
    response = await root.patch(url, json={"expiry_threshold_days": 5, "expiry_urgent_days": 3})
    assert response.status_code == 200
    assert (response.json()["expiry_threshold_days"], response.json()["expiry_urgent_days"]) == (
        5,
        3,
    )
    response = await root.patch(url, json={"expiry_urgent_days": None, "contact": "ops"})
    assert response.status_code == 200
    assert response.json()["expiry_urgent_days"] == 3
    rows = [r for r in await factory.audit("tenant.update") if r.result is AuditResult.SUCCESS]
    assert rows[0].details == {
        "changes": {
            "expiry_threshold_days": {"old": 30, "new": 5},
            "expiry_urgent_days": {"old": 7, "new": 3},
        }
    }
    assert rows[1].details == {"changes": {"contact": {"old": None, "new": "ops"}}}
    failed = [r for r in await factory.audit("tenant.update") if r.result is AuditResult.FAILURE]
    assert len(failed) == 2


async def test_tenant_admin_may_change_own_tenant_only(
    make_client: ClientFactory, factory: Factory
) -> None:
    acme, beta = await factory.tenant("Acme"), await factory.tenant("Beta")
    site = await factory.site(acme, "HQ")
    await factory.user("admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("site-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site)])
    admin, readonly, site_admin = make_client(), make_client(), make_client()
    await login(admin, "admin")
    await login(readonly, "ro")
    await login(site_admin, "site-admin")
    body = {"expiry_urgent_days": 10}
    response = await admin.patch(f"/api/tenants/{acme.id}", json=body)
    assert response.status_code == 200
    assert response.json()["expiry_urgent_days"] == 10
    assert (await admin.patch(f"/api/tenants/{beta.id}", json=body)).status_code == 404
    assert (await readonly.patch(f"/api/tenants/{acme.id}", json=body)).status_code == 403
    assert (await site_admin.patch(f"/api/tenants/{acme.id}", json=body)).status_code == 403
    assert (await readonly.get(f"/api/tenants/{acme.id}")).json()["expiry_urgent_days"] == 10


async def test_check_constraint(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    for threshold, urgent in ((10, 11), (30, 0), (400, 366)):
        async with sessionmaker() as db:
            db.add(
                Tenant(
                    name=f"T{threshold}-{urgent}",
                    expiry_threshold_days=threshold,
                    expiry_urgent_days=urgent,
                )
            )
            with pytest.raises(IntegrityError):
                await db.commit()


async def test_migration_round_trip_keeps_the_check(pg_server: PgServer, database: str) -> None:
    """0009 adds the column; existing tenants with a small threshold get that threshold."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    column = text(
        "SELECT count(*) FROM information_schema.columns"
        " WHERE table_name = 'tenant' AND column_name = 'expiry_urgent_days'"
    )
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0008")
        async with engine.begin() as conn:
            assert await conn.scalar(column) == 0
            await conn.execute(
                text(
                    "INSERT INTO tenant (name, expiry_threshold_days)"
                    " VALUES ('Short', 3), ('Usual', 30)"
                )
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            rows = await conn.execute(
                text("SELECT name, expiry_urgent_days FROM tenant ORDER BY name")
            )
            assert [tuple(r) for r in rows] == [("Short", 3), ("Usual", 7)]
    finally:
        await engine.dispose()
