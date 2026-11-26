"""Operator CLI and the Alembic migration."""

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.ext.asyncio import create_async_engine

import app.models  # noqa: F401
from app.audit.log import verify_chain
from app.auth.rbac import Permission
from app.cli import CLIError, create_admin
from app.db.base import Base
from app.models import AuditResult, Role
from tests.conftest import ClientFactory, PgServer
from tests.helpers import Factory, login


async def test_create_admin_and_log_in(make_client: ClientFactory, factory: Factory) -> None:
    user = await create_admin(
        factory.sessionmaker, "root", "a very long password", trusted_ips=["203.0.113.0/24"]
    )
    client = make_client("203.0.113.9")
    await login(client, "root", "a very long password")
    me = (await client.get("/api/me")).json()
    assert me["roles"] == [
        {
            "role": Role.SYSTEM_ADMIN,
            "tenant_id": None,
            "site_id": None,
            "permissions": sorted(Permission),
        }
    ]
    (row,) = await factory.audit("user.create")
    assert row.result is AuditResult.SUCCESS
    assert row.actor_label == "system:cli"
    assert row.object_id == str(user.id)
    assert "a very long password" not in str(row.details)
    # Not from a trusted source.
    rejected = await make_client("198.51.100.1").post(
        "/api/auth/login", json={"username": "root", "password": "a very long password"}
    )
    assert rejected.status_code == 401


@pytest.mark.parametrize(
    ("password", "ips", "code"),
    [
        ("short", [], "password_too_short"),
        ("a very long password", ["10.0.0.1/8"], "invalid_network"),
    ],
)
async def test_create_admin_validation(
    factory: Factory, password: str, ips: list[str], code: str
) -> None:
    with pytest.raises(CLIError, match=code):
        await create_admin(factory.sessionmaker, "root", password, trusted_ips=ips)


async def test_create_admin_rejects_duplicate(factory: Factory) -> None:
    await create_admin(factory.sessionmaker, "root", "a very long password")
    with pytest.raises(CLIError, match="username_taken"):
        await create_admin(factory.sessionmaker, "ROOT", "a very long password")
    async with factory.sessionmaker() as db:
        assert (await verify_chain(db)).ok


async def test_migration_matches_models(pg_server: PgServer, database: str) -> None:
    """The migrated schema has no drift from the ORM models (same check as `alembic check`)."""
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            diff = await conn.run_sync(
                lambda sync: compare_metadata(MigrationContext.configure(sync), Base.metadata)
            )
    finally:
        await engine.dispose()
    assert diff == []
