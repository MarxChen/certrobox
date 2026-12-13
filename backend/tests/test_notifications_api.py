"""Notification bell (UI v2 WP-5, V2-Q6 A): push results of the last 7 days that need a look
and urgent / expired certificates, each in its list's scope (Site and tenant filtering), the
unread counts against the caller's last-seen time, ``POST /seen``, 403 without ``cert.read``,
and no audit records (reads, M1a; personal preferences, M1e)."""

import asyncio
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.agent.protocol import Outcome
from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.models import Binding, Certificate, CertVersion, Role, Site, Target, Tenant
from app.models.push import PushJob, PushJobType, PushStatus, PushTrigger
from tests.cert_api_helpers import created_id, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


FAKE = DeviceDefinition(
    kind="fakegate",
    default_port=8443,
    services=("management",),
    credential=FakeCredential,
    params=NoParams,
)


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture
def devices(app: FastAPI) -> DeviceRegistry:
    registry = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=registry)
    return registry


@dataclass
class World:
    shared: str
    on_site2: str
    fine: str
    beta_cert: str
    b1: str
    b2: str
    bb: str


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def new_binding(client: AsyncClient, site: Site, name: str, cert: str) -> str:
    response = await client.post(
        "/api/targets",
        json={"site_id": str(site.id), "name": name, "kind": "fakegate", "host": "10.16.0.5"},
    )
    assert response.status_code == 201, response.text
    target = response.json()["id"]
    response = await client.post(
        f"/api/targets/{target}/bindings", json={"service": "management", "certificate_id": cert}
    )
    assert response.status_code == 201, response.text
    binding_id: str = response.json()["id"]
    return binding_id


async def expire_in(factory: Factory, cert_id: str, delta: timedelta) -> datetime:
    """Move the current version's not_after to now + delta."""
    not_after = datetime.now(UTC) + delta
    async with factory.sessionmaker() as db:
        cert = await db.get(Certificate, uuid.UUID(cert_id))
        assert cert is not None
        version = await db.get(CertVersion, cert.current_version_id)
        assert version is not None
        version.not_after = not_after
        await db.commit()
    return not_after


async def add_job(
    factory: Factory,
    binding_id: str,
    *,
    minutes_ago: int,
    outcome: Outcome,
    job_type: PushJobType = PushJobType.PUSH,
) -> str:
    async with factory.sessionmaker() as db:
        binding = await db.get(Binding, uuid.UUID(binding_id))
        assert binding is not None
        cert = await db.get(Certificate, binding.certificate_id)
        assert cert is not None
        assert cert.current_version_id is not None
        target = await db.get(Target, binding.target_id)
        assert target is not None
        finished = datetime.now(UTC) - timedelta(minutes=minutes_ago)
        job = PushJob(
            tenant_id=binding.tenant_id,
            site_id=target.site_id,
            job_type=job_type,
            target_id=binding.target_id,
            binding_id=binding.id,
            target_name=target.name,
            target_kind="fakegate",
            service=binding.service,
            certificate_id=binding.certificate_id,
            version_id=cert.current_version_id,
            status=PushStatus.DONE,
            outcome=outcome,
            trigger=PushTrigger.MANUAL,
            created_at=finished - timedelta(seconds=30),
            finished_at=finished,
        )
        db.add(job)
        await db.commit()
        return str(job.id)


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory, devices: DeviceRegistry) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    async with factory.sessionmaker() as db:
        for tenant_id in (acme.id, beta.id):
            tenant = await db.get(Tenant, tenant_id)
            assert tenant is not None
            tenant.expiry_threshold_days = 30
            tenant.expiry_urgent_days = 7
        await db.commit()
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    beta_site = await factory.site(beta, "Beta DC")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    acme_admin = await as_user(make_client, "acme-admin")
    beta_admin = await as_user(make_client, "beta-admin")
    shared = await created_id(acme_admin, "shared.example.com")
    on_site2 = await created_id(acme_admin, "site2.example.com", [site2.id])
    fine = await created_id(acme_admin, "fine.example.com")
    beta_cert = await created_id(beta_admin, "beta.example.com")
    await expire_in(factory, shared, -timedelta(days=3))
    await expire_in(factory, on_site2, timedelta(days=2))
    await expire_in(factory, fine, timedelta(days=200))
    await expire_in(factory, beta_cert, -timedelta(days=1))
    return World(
        shared=shared,
        on_site2=on_site2,
        fine=fine,
        beta_cert=beta_cert,
        b1=await new_binding(acme_admin, site1, "fw1", shared),
        b2=await new_binding(acme_admin, site2, "fw2", on_site2),
        bb=await new_binding(beta_admin, beta_site, "fw-beta", beta_cert),
    )


async def notices(client: AsyncClient) -> dict[str, Any]:
    response = await client.get("/api/notifications")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


async def test_groups_unread_and_seen(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    failed = await add_job(factory, world.b1, minutes_ago=10, outcome=Outcome.FAILED_UNCHANGED)
    unconfirmed = await add_job(factory, world.b2, minutes_ago=5, outcome=Outcome.UNCONFIRMED)
    # Not listed: a success, a result older than 7 days, and the other tenant's failure.
    await add_job(factory, world.b1, minutes_ago=1, outcome=Outcome.SUCCESS)
    await add_job(factory, world.b1, minutes_ago=8 * 24 * 60, outcome=Outcome.ROLLED_BACK)
    await add_job(factory, world.bb, minutes_ago=3, outcome=Outcome.ROLLBACK_FAILED)

    admin = await as_user(make_client, "acme-admin")
    audits = len(await factory.audit())
    body = await notices(admin)
    assert (body["limit"], body["push_days"], body["seen_at"]) == (10, 7, None)
    push = body["push"]
    assert [j["id"] for j in push["items"]] == [unconfirmed, failed]
    assert push["items"][0]["certificate_name"] == "site2.example.com"
    assert (push["total"], push["unread"]) == (2, 2)
    expiry = body["expiry"]
    # Newest status change first: expired 3 days ago, then urgent since 6 days ago.
    assert [(e["name"], e["expiry_status"]) for e in expiry["items"]] == [
        ("shared.example.com", "expired"),
        ("site2.example.com", "urgent"),
    ]
    urgent = expiry["items"][1]
    # Urgent once fewer than urgent_days + 1 whole days are left.
    assert parse(urgent["since"]) == parse(urgent["not_after"]) - timedelta(days=8)
    assert expiry["items"][0]["since"] == expiry["items"][0]["not_after"]
    assert (expiry["total"], expiry["unread"]) == (2, 2)

    response = await admin.post("/api/notifications/seen")
    assert response.status_code == 200, response.text
    seen_at = response.json()["seen_at"]
    body = await notices(admin)
    assert body["seen_at"] == seen_at
    assert (body["push"]["unread"], body["expiry"]["unread"]) == (0, 0)
    assert (body["push"]["total"], body["expiry"]["total"]) == (2, 2)

    # Newer than the last look: unread again.
    await add_job(factory, world.b1, minutes_ago=-1, outcome=Outcome.ROLLBACK_FAILED)
    # Expired after the last look (and before now).
    await asyncio.sleep(1.2)
    await expire_in(factory, world.fine, -timedelta(milliseconds=200))
    body = await notices(admin)
    assert (body["push"]["unread"], body["push"]["total"]) == (1, 3)
    assert (body["expiry"]["unread"], body["expiry"]["total"]) == (1, 3)
    assert len(await factory.audit()) == audits

    # Kept in the preferences, which other changes do not drop.
    response = await admin.patch("/api/me/preferences", json={"theme": "dark"})
    assert response.status_code == 200, response.text
    assert response.json()["notifications_seen_at"] == seen_at
    me = (await admin.get("/api/me")).json()
    assert me["preferences"]["notifications_seen_at"] == seen_at
    # Only the server sets it.
    response = await admin.patch(
        "/api/me/preferences", json={"notifications_seen_at": "2000-01-01T00:00:00Z"}
    )
    assert response.status_code == 422


async def test_scope(make_client: ClientFactory, world: World, factory: Factory) -> None:
    await add_job(factory, world.b1, minutes_ago=10, outcome=Outcome.REJECTED)
    await add_job(factory, world.b2, minutes_ago=5, outcome=Outcome.FAILED_NOT_ROLLED_BACK)
    await add_job(factory, world.bb, minutes_ago=3, outcome=Outcome.ROLLED_BACK)

    site1 = await as_user(make_client, "site1-admin")
    body = await notices(site1)
    assert [j["target_name"] for j in body["push"]["items"]] == ["fw1"]
    assert [e["name"] for e in body["expiry"]["items"]] == ["shared.example.com"]
    assert (body["push"]["total"], body["expiry"]["total"]) == (1, 1)

    beta = await as_user(make_client, "beta-admin")
    body = await notices(beta)
    assert [j["target_name"] for j in body["push"]["items"]] == ["fw-beta"]
    assert [e["name"] for e in body["expiry"]["items"]] == ["beta.example.com"]

    # One account's last look does not mark another's.
    await beta.post("/api/notifications/seen")
    body = await notices(await as_user(make_client, "acme-admin"))
    assert body["seen_at"] is None
    assert body["push"]["unread"] == 2


async def test_limit(
    make_client: ClientFactory, world: World, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    for minutes in (1, 2, 3):
        await add_job(factory, world.b1, minutes_ago=minutes, outcome=Outcome.FAILED_UNCHANGED)
    monkeypatch.setattr("app.api.routes.notifications.NOTICE_LIMIT", 2)
    body = await notices(await as_user(make_client, "acme-admin"))
    assert (len(body["push"]["items"]), body["push"]["total"]) == (2, 3)
    assert (len(body["expiry"]["items"]), body["expiry"]["total"]) == (2, 2)
    assert body["limit"] == 2


async def test_needs_cert_read(make_client: ClientFactory, world: World) -> None:
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get("/api/notifications")).status_code == 403
    assert (await auditor.post("/api/notifications/seen")).status_code == 403
