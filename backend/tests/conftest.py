"""Test infrastructure.

A PostgreSQL 18 container is started once per session via the Docker SDK (bound to 127.0.0.1
only, no docker.sock mounted anywhere; set
``CRX_TEST_DATABASE_URL=postgresql://user:pass@host:port/postgres`` to use an existing server).
Migrations run once into a template database, which also exercises the Alembic revision; every
test then gets its own ``CREATE DATABASE ... TEMPLATE`` copy. A fresh database per test (rather
than rolling back a transaction) is needed because the audit log writes failure records in
independent transactions and blocks DELETE / TRUNCATE.
"""

import asyncio
import ipaddress
import os
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import asyncpg
import docker
import pytest
from alembic.config import Config
from docker.models.containers import Container
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import URL, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from alembic import command
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.egress.guard import IPAddress
from app.egress.jobs import EgressDeps
from app.main import create_app
from app.vault import Vault
from tests.helpers import Factory

BACKEND_DIR = Path(__file__).resolve().parent.parent
PG_IMAGE = "postgres:18"
TEMPLATE_DB = "crx_test_template"
# nginx on crx_ingress in production; tests send "proxied" requests from this peer.
PROXY_SUBNET = "10.77.77.32/27"
PROXY_PEER = "10.77.77.34"
# Same origin as the test clients' base_url, so SSO redirects come back to them.
PUBLIC_BASE_URL = "https://crx.test"
EGRESS_TEST_IP = "203.0.113.10"


@dataclass(frozen=True)
class PgServer:
    host: str
    port: int
    user: str
    password: str

    def url(self, database: str) -> URL:
        return URL.create(
            "postgresql+asyncpg",
            username=self.user,
            password=self.password,
            host=self.host,
            port=self.port,
            database=database,
        )

    async def admin(self, *statements: str) -> None:
        conn = await asyncpg.connect(
            host=self.host,
            port=self.port,
            user=self.user,
            password=self.password,
            database="postgres",
        )
        try:
            for statement in statements:
                await conn.execute(statement)
        finally:
            await conn.close()


@pytest.fixture(scope="session")
def pg_server() -> Iterator[PgServer]:
    external = os.environ.get("CRX_TEST_DATABASE_URL")
    if external:
        url = make_url(external)
        yield PgServer(
            url.host or "127.0.0.1", url.port or 5432, url.username or "", url.password or ""
        )
        return

    password = secrets.token_hex(16)
    container = docker.from_env().containers.run(
        PG_IMAGE,
        detach=True,
        remove=True,
        environment={"POSTGRES_USER": "crx", "POSTGRES_PASSWORD": password},
        ports={"5432/tcp": ("127.0.0.1", None)},  # loopback only, random port
        labels={"org.certrobox.purpose": "pytest"},
    )
    try:
        port = _wait_for_postgres(container)
        yield PgServer("127.0.0.1", port, "crx", password)
    finally:
        container.stop(timeout=5)


def _wait_for_postgres(container: Container, timeout: float = 60) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        container.reload()
        bindings = container.attrs["NetworkSettings"]["Ports"].get("5432/tcp")
        # The image restarts the server once after initdb; wait until it accepts TCP.
        if bindings:
            code, _ = container.exec_run(["pg_isready", "-h", "127.0.0.1", "-U", "crx"])
            if code == 0:
                return int(bindings[0]["HostPort"])
        time.sleep(0.5)
    raise RuntimeError("PostgreSQL test container did not become ready")


@pytest.fixture(scope="session")
def template_db(pg_server: PgServer) -> str:
    asyncio.run(
        pg_server.admin(
            f"DROP DATABASE IF EXISTS {TEMPLATE_DB} WITH (FORCE)", f"CREATE DATABASE {TEMPLATE_DB}"
        )
    )
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = pg_server.url(TEMPLATE_DB)
    command.upgrade(cfg, "head")
    return TEMPLATE_DB


@pytest.fixture
async def database(pg_server: PgServer, template_db: str) -> AsyncIterator[str]:
    name = f"crx_test_{uuid.uuid4().hex[:12]}"
    await pg_server.admin(f"CREATE DATABASE {name} TEMPLATE {template_db}")
    yield name
    await pg_server.admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture
def settings(pg_server: PgServer, database: str) -> Settings:
    return Settings(
        db_host=pg_server.host,
        db_port=pg_server.port,
        db_name=database,
        db_user=pg_server.user,
        db_password=SecretStr(pg_server.password),
        trusted_proxies=(ipaddress.ip_network(PROXY_SUBNET),),
        master_key_file=None,
        public_base_url=PUBLIC_BASE_URL,
        docker_network=ipaddress.ip_network("10.77.77.0/24"),
    )


@pytest.fixture
def vault() -> Vault:
    return Vault(os.urandom(32))


async def fake_resolver(host: str, port: int) -> list[IPAddress]:
    """Every name resolves to one public test address (respx answers for it)."""
    return [ipaddress.ip_address(EGRESS_TEST_IP)]


@pytest.fixture
def egress() -> InlineEgressClient:
    return InlineEgressClient()


@pytest.fixture
async def app(
    settings: Settings, vault: Vault, egress: InlineEgressClient
) -> AsyncIterator[FastAPI]:
    application = create_app(settings, vault, egress)
    egress.deps = EgressDeps(
        application.state.resources.sessionmaker, vault, settings, resolver=fake_resolver
    )
    yield application
    await application.state.engine.dispose()


@pytest.fixture
def sessionmaker(app: FastAPI) -> async_sessionmaker[AsyncSession]:
    sm: async_sessionmaker[AsyncSession] = app.state.resources.sessionmaker
    return sm


@pytest.fixture
def factory(sessionmaker: async_sessionmaker[AsyncSession], vault: Vault) -> Factory:
    return Factory(sessionmaker, vault)


ClientFactory = Callable[..., AsyncClient]


@pytest.fixture
async def make_client(app: FastAPI) -> AsyncIterator[ClientFactory]:
    """``make_client(ip)`` returns a client whose TCP peer address is ``ip``."""
    clients: list[AsyncClient] = []

    def factory(ip: str = "198.51.100.10") -> AsyncClient:
        transport = ASGITransport(app=app, client=(ip, 40000))
        client = AsyncClient(transport=transport, base_url="https://crx.test")
        clients.append(client)
        return client

    yield factory
    for client in clients:
        await client.aclose()


@pytest.fixture
def client(make_client: ClientFactory) -> AsyncClient:
    return make_client()
