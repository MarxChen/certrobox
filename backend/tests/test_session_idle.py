"""Idle logout: platform default, per-tenant override, enforcement, audit (approved 2026-12-10)."""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

import pytest
from alembic.config import Config
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.auth.sessions as sessions
from alembic import command
from app.api.deps import BACKGROUND_HEADER
from app.auth.tokens import new_token, token_hash
from app.core.config import Settings
from app.main import create_app
from app.models import AuditResult, Role, Tenant, User, UserSession
from app.services.system_settings import platform_session_idle_minutes, save_settings
from tests.conftest import BACKEND_DIR, ClientFactory, PgServer
from tests.helpers import Factory, login

ME = "/api/me"


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _set_tenant_idle(factory: Factory, tenant: Tenant, minutes: int | None) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(
            update(Tenant).where(Tenant.id == tenant.id).values(session_idle_minutes=minutes)
        )
        await db.commit()


async def _idle_for(factory: Factory, user: User, minutes: float) -> None:
    """Pretend the user's sessions were last used ``minutes`` ago."""
    async with factory.sessionmaker() as db:
        await db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id)
            .values(last_seen_at=datetime.now(UTC) - timedelta(minutes=minutes))
        )
        await db.commit()


async def _sessions_of(factory: Factory, user: User) -> list[UserSession]:
    async with factory.sessionmaker() as db:
        return list(await db.scalars(select(UserSession).where(UserSession.user_id == user.id)))


# --- effective value ---------------------------------------------------------------------


async def test_me_reports_platform_default_and_tenant_override(
    make_client: ClientFactory, factory: Factory
) -> None:
    acme = await factory.tenant("Acme")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("ops", tenant=acme, roles=[(Role.OPERATOR, None)])
    root, ops = make_client(), make_client()
    await login(root, "root")
    await login(ops, "ops")

    for client in (root, ops):
        body = (await client.get(ME)).json()
        assert (
            body["session_idle_minutes"],
            body["session_idle_source"],
            body["session_idle_platform_minutes"],
        ) == (30, "platform", 30)

    await _set_tenant_idle(factory, acme, 5)
    body = (await ops.get(ME)).json()
    assert (body["session_idle_minutes"], body["session_idle_source"]) == (5, "tenant")
    assert body["session_idle_platform_minutes"] == 30
    # Platform accounts never take a tenant's value.
    assert (await root.get(ME)).json()["session_idle_minutes"] == 30


async def test_malformed_stored_platform_value_falls_back(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    for bad in (0, 481, "15", True, None):
        async with sessionmaker() as db:
            await save_settings(db, {"session_idle_minutes": bad})
            await db.commit()
            assert await platform_session_idle_minutes(db) == 30
    async with sessionmaker() as db:
        await save_settings(db, {"session_idle_minutes": 480})
        await db.commit()
        assert await platform_session_idle_minutes(db) == 480


# --- platform setting --------------------------------------------------------------------


async def test_platform_setting_range_permission_and_audit(
    root: AsyncClient, make_client: ClientFactory, factory: Factory
) -> None:
    assert (await root.get("/api/settings")).json()["session_idle_minutes"] == 30
    for bad in (0, 481, "soon"):
        response = await root.patch("/api/settings", json={"session_idle_minutes": bad})
        assert response.status_code == 422
    response = await root.patch("/api/settings", json={"session_idle_minutes": 15})
    assert response.status_code == 200
    assert response.json()["session_idle_minutes"] == 15
    (row,) = [r for r in await factory.audit("settings.update") if r.result is AuditResult.SUCCESS]
    assert row.details == {"changes": {"session_idle_minutes": {"old": 30, "new": 15}}}

    # Only system administrators change platform settings.
    acme = await factory.tenant("Acme")
    await factory.user("admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "admin")
    response = await admin.patch("/api/settings", json={"session_idle_minutes": 480})
    assert response.status_code == 403
    assert (await admin.get(ME)).json()["session_idle_minutes"] == 15
    failed = [r for r in await factory.audit("settings.update") if r.result is AuditResult.FAILURE]
    assert len(failed) == 1


# --- tenant override ---------------------------------------------------------------------


async def test_tenant_override_create_update_null_and_audit(
    root: AsyncClient, factory: Factory
) -> None:
    created = await root.post("/api/tenants", json={"name": "Acme", "session_idle_minutes": 20})
    assert created.status_code == 201
    assert created.json()["session_idle_minutes"] == 20
    plain = (await root.post("/api/tenants", json={"name": "Plain"})).json()
    assert plain["session_idle_minutes"] is None
    for bad in (0, 481):
        response = await root.post(
            "/api/tenants", json={"name": "Bad", "session_idle_minutes": bad}
        )
        assert response.status_code == 422

    url = f"/api/tenants/{created.json()['id']}"
    # Leaving the field out keeps the value.
    response = await root.patch(url, json={"contact": "ops"})
    assert response.json()["session_idle_minutes"] == 20
    response = await root.patch(url, json={"session_idle_minutes": 480})
    assert response.json()["session_idle_minutes"] == 480
    assert (await root.patch(url, json={"session_idle_minutes": 481})).status_code == 422
    # An explicit null goes back to the platform default.
    response = await root.patch(url, json={"session_idle_minutes": None})
    assert response.status_code == 200
    assert response.json()["session_idle_minutes"] is None

    rows = [r for r in await factory.audit("tenant.update") if r.result is AuditResult.SUCCESS]
    assert [r.details for r in rows] == [
        {"changes": {"contact": {"old": None, "new": "ops"}}},
        {"changes": {"session_idle_minutes": {"old": 20, "new": 480}}},
        {"changes": {"session_idle_minutes": {"old": 480, "new": None}}},
    ]


async def test_tenant_admin_may_change_own_tenant_only(
    make_client: ClientFactory, factory: Factory
) -> None:
    acme, beta = await factory.tenant("Acme"), await factory.tenant("Beta")
    site = await factory.site(acme, "HQ")
    await factory.user("admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("site-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    admin, readonly, site_admin, beta_admin = (make_client() for _ in range(4))
    await login(admin, "admin")
    await login(readonly, "ro")
    await login(site_admin, "site-admin")
    await login(beta_admin, "beta-admin")

    body = {"session_idle_minutes": 45}
    response = await admin.patch(f"/api/tenants/{acme.id}", json=body)
    assert response.status_code == 200
    assert (await admin.get(ME)).json()["session_idle_minutes"] == 45
    # Another customer's tenant does not exist for this caller.
    assert (await admin.patch(f"/api/tenants/{beta.id}", json=body)).status_code == 404
    assert (await admin.get(f"/api/tenants/{beta.id}")).status_code == 404
    assert (await readonly.patch(f"/api/tenants/{acme.id}", json=body)).status_code == 403
    assert (await site_admin.patch(f"/api/tenants/{acme.id}", json=body)).status_code == 403
    assert (await readonly.get(f"/api/tenants/{acme.id}")).json()["session_idle_minutes"] == 45
    # The other customer is unaffected.
    assert (await beta_admin.get(ME)).json()["session_idle_minutes"] == 30
    assert (await beta_admin.get(f"/api/tenants/{acme.id}")).status_code == 404

    results = [(r.result, r.reason) for r in await factory.audit("tenant.update")]
    assert results.count((AuditResult.SUCCESS, None)) == 1
    assert (AuditResult.FAILURE, "not_found") in results
    assert (AuditResult.FAILURE, "forbidden") in results


async def test_check_constraint(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    for minutes in (0, 481):
        async with sessionmaker() as db:
            db.add(Tenant(name=f"T{minutes}", session_idle_minutes=minutes))
            with pytest.raises(IntegrityError):
                await db.commit()


# --- enforcement -------------------------------------------------------------------------


async def test_tenant_value_applies_to_existing_sessions_and_is_audited_once(
    make_client: ClientFactory, factory: Factory
) -> None:
    acme = await factory.tenant("Acme")
    user = await factory.user("ops", tenant=acme, roles=[(Role.OPERATOR, None)])
    client = make_client()
    await login(client, "ops")

    await _idle_for(factory, user, 6)
    assert (await client.get(ME)).status_code == 200  # platform default: 30 minutes

    # Shortening the customer's value takes effect on the session already open.
    await _set_tenant_idle(factory, acme, 5)
    await _idle_for(factory, user, 6)
    response = await client.get(ME)
    assert response.status_code == 401
    assert response.json() == {"detail": "session_expired"}
    # The session is gone for good; later requests are plain "not authenticated".
    response = await client.get(ME)
    assert response.json() == {"detail": "not_authenticated"}

    (session,) = await _sessions_of(factory, user)
    assert session.revoked_at is not None
    assert session.revoked_reason == "idle_timeout"
    (row,) = await factory.audit("session.expired")
    assert row.result is AuditResult.SUCCESS
    assert row.actor_user_id == user.id
    assert row.tenant_id == acme.id
    assert row.object_id == str(session.id)
    assert row.details == {"reason": "idle_timeout", "idle_minutes": 5, "idle_source": "tenant"}


async def test_platform_account_follows_platform_setting(
    root: AsyncClient, factory: Factory
) -> None:
    assert (await root.patch("/api/settings", json={"session_idle_minutes": 5})).status_code == 200
    user = await factory.by_username("root")
    await _idle_for(factory, user, 4)
    assert (await root.get(ME)).status_code == 200
    await _idle_for(factory, user, 6)
    assert (await root.get(ME)).json() == {"detail": "session_expired"}
    (row,) = await factory.audit("session.expired")
    assert row.tenant_id is None
    assert row.details == {"reason": "idle_timeout", "idle_minutes": 5, "idle_source": "platform"}


async def test_absolute_limit_is_reported_separately(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    async with factory.sessionmaker() as db:
        await db.execute(
            update(UserSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await db.commit()
    assert (await client.get(ME)).json() == {"detail": "session_expired"}
    (session,) = await _sessions_of(factory, user)
    assert session.revoked_reason == "absolute_timeout"
    (row,) = await factory.audit("session.expired")
    assert row.details["reason"] == "absolute_timeout"


async def test_external_accounts_follow_the_same_limit(
    app: FastAPI, make_client: ClientFactory, factory: Factory
) -> None:
    """SSO accounts have no password policy, but the idle logout still applies to them."""
    acme = await factory.tenant("Acme")
    await _set_tenant_idle(factory, acme, 5)
    user = await factory.user("sso", tenant=acme, roles=[(Role.READONLY, None)], sso_only=True)
    token = new_token()
    now = datetime.now(UTC)
    async with factory.sessionmaker() as db:
        db.add(
            UserSession(
                user_id=user.id,
                token_hash=token_hash(token),
                csrf_token_hash=token_hash(new_token()),
                login_provider="oidc",
                last_seen_at=now - timedelta(minutes=6),
                expires_at=now + timedelta(hours=1),
            )
        )
        await db.commit()
    client = make_client()
    client.cookies.set(app.state.resources.cookies.session_name, token, domain="crx.test")
    assert (await client.get(ME)).json() == {"detail": "session_expired"}
    (row,) = await factory.audit("session.expired")
    assert row.details["idle_source"] == "tenant"


class Clock:
    """Controls ``utcnow()`` in app.auth.sessions (session checks and last_seen_at)."""

    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    fake = Clock()
    monkeypatch.setattr(sessions, "utcnow", fake)
    return fake


async def test_one_minute_limit_with_activity_every_30_seconds(
    make_client: ClientFactory, factory: Factory, clock: Clock
) -> None:
    """last_seen_at used to be written once a minute, which ended 1-minute sessions in use."""
    acme = await factory.tenant("Acme")
    await _set_tenant_idle(factory, acme, 1)
    await factory.user("ops", tenant=acme, roles=[(Role.OPERATOR, None)])
    client = make_client()
    await login(client, "ops")  # last_seen_at = clock.now
    for _ in range(6):
        clock.advance(30)
        assert (await client.get(ME)).status_code == 200
    clock.advance(61)
    assert (await client.get(ME)).json() == {"detail": "session_expired"}


async def test_background_requests_do_not_count_as_activity(
    make_client: ClientFactory, factory: Factory, clock: Clock
) -> None:
    acme = await factory.tenant("Acme")
    await _set_tenant_idle(factory, acme, 1)
    await factory.user("ops", tenant=acme, roles=[(Role.OPERATOR, None)])
    client = make_client()
    await login(client, "ops")
    background = {BACKGROUND_HEADER: "1"}
    clock.advance(30)
    assert (await client.get(ME, headers=background)).status_code == 200
    clock.advance(31)
    # Still checked: the polling request itself is refused once the limit has passed.
    response = await client.get(ME, headers=background)
    assert response.json() == {"detail": "session_expired"}


async def test_write_resolution_scales_with_the_limit() -> None:
    def resolution(minutes: int) -> timedelta:
        return sessions.last_seen_resolution(sessions.IdleLimit(minutes, "platform"))

    assert resolution(1) == timedelta(seconds=6)
    assert resolution(5) == timedelta(seconds=30)
    assert resolution(10) == resolution(30) == resolution(480) == timedelta(seconds=60)


# --- deployment --------------------------------------------------------------------------


async def test_retired_environment_variable_logs_a_warning(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("CRX_SESSION_IDLE_MINUTES", "45")
    with caplog.at_level(logging.WARNING, logger="app.main"):
        application = create_app(settings)
    await application.state.engine.dispose()
    assert "CRX_SESSION_IDLE_MINUTES is no longer used" in caplog.text
    assert "45" not in caplog.text


async def test_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0019 adds a nullable column: existing customers follow the platform default."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    column = text(
        "SELECT count(*) FROM information_schema.columns"
        " WHERE table_name = 'tenant' AND column_name = 'session_idle_minutes'"
    )
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0018")
        async with engine.begin() as conn:
            assert await conn.scalar(column) == 0
            await conn.execute(text("INSERT INTO tenant (name) VALUES ('Existing')"))
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            value = await conn.scalar(
                text("SELECT session_idle_minutes FROM tenant WHERE name = 'Existing'")
            )
            assert value is None
    finally:
        await engine.dispose()
