"""Operator CLI and the Alembic migration."""

import asyncio
import json
import uuid

import pytest
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

import app.models  # noqa: F401
from alembic import command
from app.audit.log import verify_chain
from app.auth.rbac import Permission
from app.checker import evaluate_certificates
from app.cli import CLIError, create_admin
from app.db.base import Base
from app.models import AuditResult, Role
from tests import checker_fixtures
from tests.conftest import BACKEND_DIR, ClientFactory, PgServer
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
        ("short", [], "password_policy_violation: too_short"),
        ("root password 12345", [], "contains_username"),
        ("password1234", [], "common_password"),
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


async def test_password_policy_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0003 downgrades cleanly and upgrades again (re-seeding the system default)."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    # env.py runs its own event loop, so Alembic must run outside this one.
    await asyncio.to_thread(command.downgrade, cfg, "0002")
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            exists = await conn.scalar(text("SELECT to_regclass('password_policy')"))
            assert exists is None
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    text("SELECT name, is_default FROM password_policy WHERE tenant_id IS NULL")
                )
            ).all()
    finally:
        await engine.dispose()
    assert [tuple(r) for r in rows] == [("predefined-pwd-rule", True)]


async def test_external_identity_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0004 downgrades to 0003 cleanly and upgrades again; external accounts are backfilled."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    await asyncio.to_thread(command.downgrade, cfg, "0003")
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT to_regclass('tenant_idp')")) is None
            await conn.execute(
                text(
                    "INSERT INTO app_user (username, password_hash) VALUES"
                    " ('has-password', 'x'), ('no-password', NULL)"
                )
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            rows = (
                await conn.execute(text("SELECT username, account_type FROM app_user ORDER BY 1"))
            ).all()
    finally:
        await engine.dispose()
    assert [tuple(r) for r in rows] == [("has-password", "local"), ("no-password", "external")]


async def test_certificate_library_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0005 downgrades to 0004 cleanly (tables and the circular foreign key) and upgrades again."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    tables = ("certificate", "certificate_site", "cert_version")
    await asyncio.to_thread(command.downgrade, cfg, "0004")
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            for table in tables:
                assert await conn.scalar(text(f"SELECT to_regclass('{table}')")) is None
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            for table in tables:
                assert await conn.scalar(text(f"SELECT to_regclass('{table}')")) is not None
    finally:
        await engine.dispose()


async def test_private_key_required_migration_round_trip(
    pg_server: PgServer, database: str
) -> None:
    """0006 makes cert_version.private_key_enc NOT NULL; downgrading makes it nullable again."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT is_nullable FROM information_schema.columns"
        " WHERE table_name = 'cert_version' AND column_name = 'private_key_enc'"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) == "NO"
        await asyncio.to_thread(command.downgrade, cfg, "0005")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == "YES"
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == "NO"
    finally:
        await engine.dispose()


async def test_csr_request_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0008 adds csr_request (M2 WP-6); downgrading to 0007 drops it again."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text("SELECT to_regclass('public.csr_request') IS NOT NULL")
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
        await asyncio.to_thread(command.downgrade, cfg, "0007")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is False
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
    finally:
        await engine.dispose()


async def test_leaf_name_migration_fills_old_results(pg_server: PgServer, database: str) -> None:
    """0013 adds probe_result.leaf_name and fills it from stored reports (M3 WP-6b)."""
    p = checker_fixtures.pki("old.example.com")
    report = evaluate_certificates(
        [p.leaf.cert, p.inter.cert],
        stores=checker_fixtures.stores(p.root.cert),
        now=checker_fixtures.NOW,
        expiring_within_days=30,
    )
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0012")
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO probe_result (kind, input_der, status, verdict, report)"
                    " VALUES ('file', ARRAY['\\x00'::bytea], 'done', :verdict,"
                    " CAST(:report AS jsonb))"
                ),
                {"verdict": report.verdict, "report": json.dumps(report.to_payload())},
            )
            await conn.execute(
                text(
                    "INSERT INTO probe_result (kind, target, status)"
                    " VALUES ('online', 'q', 'queued')"
                )
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            rows = await conn.execute(
                text("SELECT kind, leaf_name FROM probe_result ORDER BY kind")
            )
            assert [tuple(r) for r in rows] == [("file", "old.example.com"), ("online", None)]
    finally:
        await engine.dispose()


async def test_target_binding_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0014 adds target and binding (M4 WP-2a); downgrading to 0013 drops them again."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT to_regclass('public.target') IS NOT NULL"
        " AND to_regclass('public.binding') IS NOT NULL"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
        await asyncio.to_thread(command.downgrade, cfg, "0013")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is False
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
    finally:
        await engine.dispose()


async def test_push_job_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0015 adds push_job and push_job_step (M4 WP-2b); downgrading to 0014 drops them."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT to_regclass('public.push_job') IS NOT NULL"
        " AND to_regclass('public.push_job_step') IS NOT NULL"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
        await asyncio.to_thread(command.downgrade, cfg, "0014")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is False
            assert await conn.scalar(text("SELECT to_regclass('public.target')")) is not None
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) is True
    finally:
        await engine.dispose()


async def test_accept_no_rollback_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0016 adds push_job.accept_no_rollback (M4 WP-5a); downgrading to 0015 drops it."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT count(*) FROM information_schema.columns"
        " WHERE table_name = 'push_job' AND column_name = 'accept_no_rollback'"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 1
        await asyncio.to_thread(command.downgrade, cfg, "0015")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 0
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 1
    finally:
        await engine.dispose()


async def test_binding_check_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0017 adds binding.check_result / checked_at and target.credential_public (M4 WP-4c);
    downgrading to 0016 drops them."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT count(*) FROM information_schema.columns WHERE"
        " (table_name = 'binding' AND column_name IN ('check_result', 'checked_at'))"
        " OR (table_name = 'target' AND column_name = 'credential_public')"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 3
        await asyncio.to_thread(command.downgrade, cfg, "0016")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 0
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(query) == 3
    finally:
        await engine.dispose()


async def test_push_job_type_remove_migration_round_trip(
    pg_server: PgServer, database: str
) -> None:
    """0018 lets push_job.job_type be 'remove' (M4 WP-7); downgrading to 0017 takes it back."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    query = text(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conname = 'ck_push_job_push_job_type'"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert "'remove'" in await conn.scalar(query)
        await asyncio.to_thread(command.downgrade, cfg, "0017")
        async with engine.connect() as conn:
            assert "'remove'" not in await conn.scalar(query)
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert "'remove'" in await conn.scalar(query)
    finally:
        await engine.dispose()


async def test_binding_scope_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0020 adds binding.scope / push_job.scope and makes (target, service, scope) unique
    (M5 WP-1); downgrading to 0019 refuses while a binding has a scope, then drops them."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    columns = text(
        "SELECT count(*) FROM information_schema.columns"
        " WHERE table_name IN ('binding', 'push_job') AND column_name = 'scope'"
    )
    unique = text(
        "SELECT conname FROM pg_constraint WHERE conrelid = 'binding'::regclass AND contype = 'u'"
        # Of 0023, for a foreign key.
        " AND conname <> 'uq_binding_id_tenant_id'"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert await conn.scalar(columns) == 2
            assert await conn.scalar(unique) == "uq_binding_target_id_service_scope"
        async with engine.begin() as conn:
            # Two bindings of one service told apart by their scope. The target and certificate
            # do not matter here, so foreign keys are not enforced in this transaction.
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            ids = {"t": uuid.uuid4(), "g": uuid.uuid4(), "c": uuid.uuid4()}
            for vdom in ("root", "dmz"):
                await conn.execute(
                    text(
                        "INSERT INTO binding (id, tenant_id, target_id, service, scope,"
                        " certificate_id) VALUES (uuidv7(), :t, :g, 'sslvpn',"
                        " CAST(:scope AS jsonb), :c)"
                    ),
                    {**ids, "scope": json.dumps({"vdom": vdom})},
                )
        with pytest.raises(RuntimeError, match="scoped rows"):
            await asyncio.to_thread(command.downgrade, cfg, "0019")
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM binding"))
        await asyncio.to_thread(command.downgrade, cfg, "0019")
        async with engine.connect() as conn:
            assert await conn.scalar(columns) == 0
            assert await conn.scalar(unique) == "uq_binding_target_id_service"
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(columns) == 2
    finally:
        await engine.dispose()


async def test_target_pin_info_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0022 adds target.tls_pin_info (M5 WP-2c, an object, empty by default); downgrading to
    0021 drops it."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    column = text(
        "SELECT column_default FROM information_schema.columns"
        " WHERE table_name = 'target' AND column_name = 'tls_pin_info'"
    )
    check = text(
        "SELECT count(*) FROM pg_constraint WHERE conname = 'ck_target_tls_pin_info_object'"
    )
    engine = create_async_engine(pg_server.url(database))
    try:
        async with engine.connect() as conn:
            assert "'{}'::jsonb" in await conn.scalar(column)
            assert await conn.scalar(check) == 1
        await asyncio.to_thread(command.downgrade, cfg, "0021")
        async with engine.connect() as conn:
            assert await conn.scalar(column) is None
            assert await conn.scalar(check) == 0
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            assert await conn.scalar(check) == 1
    finally:
        await engine.dispose()


async def test_server_checks_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0023 (M5 WP-4m): the SSL Check address of a certificate group moves to the virtual server
    that listens there; where the last read does not tell which one, it stays on the binding.
    Downgrading refuses while a push is ``partly_confirmed``, then gives the binding its first
    server's address back."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    both = ["root: www-vs", "vd1: www-vs"]
    listens = "10.16.0.64:443 8000-8010;[2001:db8::1]:443"
    # Group -> its users, where they listen, the binding's address, the server it goes to.
    cases: dict[str, tuple[list[str], str, str, str | None]] = {
        "by-address": (both, listens, "www.example.com@10.16.0.64:443", both[0]),
        "range": (both, listens, "10.16.0.64:8005", both[0]),
        "ipv6": (both, listens, "www.example.com@[2001:db8::1]:443", both[1]),
        "default-port": (both, listens, "https://10.16.0.64/", both[0]),
        "only-one": (["www-vs"], "", "www.example.com:443", "www-vs"),
        "other-port": (both, listens, "10.16.0.64:9443", None),
        "host-name": (both, listens, "www.example.com:443", None),
        "same-address": (both, "10.16.0.64:443;10.16.0.64:443", "10.16.0.64:443", None),
        "cut-list": (both, "...", "10.16.0.64:443", None),
        "unused": ([], "", "10.16.0.64:443", None),
    }
    ids = {"t": uuid.uuid4(), "g": uuid.uuid4(), "c": uuid.uuid4()}
    engine = create_async_engine(pg_server.url(database))
    addresses = text(
        "SELECT b.scope ->> 'group', b.confirm, c.server, c.confirm, c.check_result"
        " FROM binding b LEFT JOIN binding_check c ON c.binding_id = b.id"
    )
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0022")
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            options = [
                {"scope": {"group": group}, "details": {"addresses": where}, "used_by": used}
                for group, (used, where, _, _) in cases.items()
            ]
            await conn.execute(
                text(
                    "INSERT INTO target_inventory (target_id, tenant_id, data, read_at)"
                    " VALUES (:g, :t, CAST(:data AS jsonb), now())"
                ),
                {
                    "g": ids["g"],
                    "t": ids["t"],
                    "data": json.dumps({"scopes": {"cert_group": options}}),
                },
            )
            for service, groups in (
                ("cert_group", [*cases, "never-read"]),
                ("other", ["only-one"]),
            ):
                for group in groups:
                    confirm = cases[group][2] if group in cases else "10.16.0.64:443"
                    await conn.execute(
                        text(
                            "INSERT INTO binding (id, tenant_id, target_id, service, scope,"
                            " certificate_id, confirm, check_result, checked_at) VALUES"
                            " (uuidv7(), :t, :g, :service, CAST(:scope AS jsonb), :c, :confirm,"
                            " 'ok', now())"
                        ),
                        {
                            **ids,
                            "service": service,
                            "scope": json.dumps({"group": group}),
                            "confirm": confirm,
                        },
                    )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.begin() as conn:
            rows = (await conn.execute(addresses)).all()
            moved = {(g, server) for g, _, server, _, _ in rows if server is not None}
            assert moved == {(g, case[3]) for g, case in cases.items() if case[3] is not None}
            for group, own, server, confirm, result in rows:
                expected = cases[group][2] if group in cases else "10.16.0.64:443"
                assert (own, confirm) == ((expected, None) if server is None else (None, expected))
                assert result == (None if server is None else "ok")
            # A push that the old schema has no word for.
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            await conn.execute(
                text(
                    "INSERT INTO push_job (id, tenant_id, site_id, target_id, binding_id,"
                    " target_name, target_kind, service, certificate_id, version_id, status,"
                    " \"trigger\", outcome) VALUES (uuidv7(), :t, :t, :g, :g, 'adc',"
                    " 'fortiadc', 'cert_group', :c, :c, 'done', 'manual', 'partly_confirmed')"
                ),
                ids,
            )
        with pytest.raises(RuntimeError, match="partly_confirmed"):
            await asyncio.to_thread(command.downgrade, cfg, "0022")
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM push_job"))
        await asyncio.to_thread(command.downgrade, cfg, "0022")
        async with engine.connect() as conn:
            found = (
                await conn.execute(text("SELECT scope ->> 'group', confirm FROM binding"))
            ).all()
            assert len(found) == len(cases) + 2
            for group, own in found:
                assert own == (cases[group][2] if group in cases else "10.16.0.64:443")
        await asyncio.to_thread(command.upgrade, cfg, "head")
    finally:
        await engine.dispose()


async def test_adds_entry_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0024 (M5 WP-4k): the bindings there are replace; the key must be one of the scope.
    Downgrading refuses while a binding adds an entry."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    change = text("UPDATE binding SET adds_entry = :key")
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0023")
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            await conn.execute(
                text(
                    "INSERT INTO binding (id, tenant_id, target_id, service, scope,"
                    " certificate_id) VALUES (uuidv7(), :i, :i, 'cert_group',"
                    ' \'{"group": "g", "member": 2}\', :i)'
                ),
                {"i": uuid.uuid4()},
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        with pytest.raises(IntegrityError, match="adds_entry_in_scope"):
            async with engine.begin() as conn:
                await conn.execute(change, {"key": "number"})
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT adds_entry FROM binding")) is None
            await conn.execute(change, {"key": "member"})
        with pytest.raises(RuntimeError, match="add an entry"):
            await asyncio.to_thread(command.downgrade, cfg, "0023")
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM binding"))
        await asyncio.to_thread(command.downgrade, cfg, "0023")
        await asyncio.to_thread(command.upgrade, cfg, "head")
    finally:
        await engine.dispose()


async def test_shared_store_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0025 (M5 WP-4p): the bindings there are keep their certificate in their own place.
    Downgrading refuses while a binding keeps it in the shared one."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0024")
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            await conn.execute(
                text(
                    "INSERT INTO binding (id, tenant_id, target_id, service, scope,"
                    " certificate_id) VALUES (uuidv7(), :i, :i, 'cert_group',"
                    ' \'{"group": "g", "member": 1}\', :i)'
                ),
                {"i": uuid.uuid4()},
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT shared_store FROM binding")) is False
            await conn.execute(text("UPDATE binding SET shared_store = true"))
        with pytest.raises(RuntimeError, match="shared certificate"):
            await asyncio.to_thread(command.downgrade, cfg, "0024")
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM binding"))
        await asyncio.to_thread(command.downgrade, cfg, "0024")
        await asyncio.to_thread(command.upgrade, cfg, "head")
    finally:
        await engine.dispose()


async def test_force_and_auto_pins_migration_round_trip(pg_server: PgServer, database: str) -> None:
    """0026 (M5 WP-4t): the targets there are keep their pins, may update them automatically and
    count as set by a person."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(database)
    engine = create_async_engine(pg_server.url(database))
    try:
        await asyncio.to_thread(command.downgrade, cfg, "0025")
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL session_replication_role = replica"))
            await conn.execute(
                text(
                    "INSERT INTO target (id, tenant_id, site_id, name, kind, host, port, tls_pins)"
                    " VALUES (uuidv7(), :i, :i, 'dev', 'fortiadc', 'dev.example', 443,"
                    " ARRAY[repeat('ab', 32)])"
                ),
                {"i": uuid.uuid4()},
            )
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.begin() as conn:
            row = (
                await conn.execute(
                    text("SELECT tls_pins, tls_pins_auto_at, tls_pins_hold FROM target")
                )
            ).one()
            assert tuple(row) == (["ab" * 32], None, False)
        await asyncio.to_thread(command.downgrade, cfg, "0025")
        await asyncio.to_thread(command.upgrade, cfg, "head")
    finally:
        await engine.dispose()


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
