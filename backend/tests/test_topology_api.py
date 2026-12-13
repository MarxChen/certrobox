"""Certificate topology API (UI v2 WP-4): the certificate, target and overview views, the newest
push job of each binding, and the scope of the binding lists (Site and tenant filtering, 404
outside, 403 without ``cert.read``). Reads write no audit records (M1a)."""

import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select

from app.agent.protocol import Outcome
from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.models import Binding, Certificate, Role, Site, Target, Tenant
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
    services=("management", "sslvpn"),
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
    acme: Tenant
    site1: Site
    site2: Site
    shared: str
    on_site2: str
    t1: str
    t2: str
    t1_management: str
    t1_sslvpn: str
    t2_management: str


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def new_target(client: AsyncClient, site: Site, name: str) -> str:
    response = await client.post(
        "/api/targets",
        json={"site_id": str(site.id), "name": name, "kind": "fakegate", "host": "10.16.0.5"},
    )
    assert response.status_code == 201, response.text
    target_id: str = response.json()["id"]
    return target_id


async def new_binding(client: AsyncClient, target: str, service: str, cert: str) -> str:
    response = await client.post(
        f"/api/targets/{target}/bindings", json={"service": service, "certificate_id": cert}
    )
    assert response.status_code == 201, response.text
    binding_id: str = response.json()["id"]
    return binding_id


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory, devices: DeviceRegistry) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    await factory.site(beta, "Beta DC")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("site2-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site2)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    admin = await as_user(make_client, "acme-admin")
    shared = await created_id(admin, "shared.example.com")
    on_site2 = await created_id(admin, "site2.example.com", [site2.id])
    t1 = await new_target(admin, site1, "fw1")
    t2 = await new_target(admin, site2, "fw2")
    return World(
        acme=acme,
        site1=site1,
        site2=site2,
        shared=shared,
        on_site2=on_site2,
        t1=t1,
        t2=t2,
        t1_management=await new_binding(admin, t1, "management", shared),
        t1_sslvpn=await new_binding(admin, t1, "sslvpn", shared),
        t2_management=await new_binding(admin, t2, "management", on_site2),
    )


async def add_job(
    factory: Factory,
    binding_id: str,
    *,
    minutes_ago: int,
    status: PushStatus = PushStatus.DONE,
    outcome: Outcome | None = Outcome.SUCCESS,
    job_type: PushJobType = PushJobType.PUSH,
) -> uuid.UUID:
    async with factory.sessionmaker() as db:
        binding = await db.get(Binding, uuid.UUID(binding_id))
        assert binding is not None
        cert = await db.get(Certificate, binding.certificate_id)
        assert cert is not None
        assert cert.current_version_id is not None
        target = await db.get(Target, binding.target_id)
        assert target is not None
        created = datetime.now(UTC) - timedelta(minutes=minutes_ago)
        job = PushJob(
            tenant_id=binding.tenant_id,
            site_id=target.site_id,
            job_type=job_type,
            target_id=binding.target_id,
            binding_id=binding.id,
            target_name="fw",
            target_kind="fakegate",
            service=binding.service,
            certificate_id=binding.certificate_id,
            version_id=cert.current_version_id,
            status=status,
            outcome=outcome,
            trigger=PushTrigger.MANUAL,
            created_at=created,
            finished_at=created if status == PushStatus.DONE else None,
        )
        db.add(job)
        await db.commit()
        return job.id


async def test_certificate_view(make_client: ClientFactory, world: World, factory: Factory) -> None:
    await add_job(factory, world.t1_management, minutes_ago=30)
    rolled_back = await add_job(
        factory, world.t1_management, minutes_ago=20, outcome=Outcome.ROLLED_BACK
    )
    # A later cleanup only tidies old objects: it is not the binding's push result.
    await add_job(factory, world.t1_management, minutes_ago=10, job_type=PushJobType.CLEANUP)
    running = await add_job(
        factory, world.t1_sslvpn, minutes_ago=1, status=PushStatus.RUNNING, outcome=None
    )
    admin = await as_user(make_client, "acme-admin")
    audits = len(await factory.audit())
    response = await admin.get(f"/api/topology/certificates/{world.shared}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["certificate"]["name"] == "shared.example.com"
    assert body["certificate"]["expiry_status"]
    assert [(b["target_name"], b["service"]) for b in body["bindings"]] == [
        ("fw1", "management"),
        ("fw1", "sslvpn"),
    ]
    jobs = {b["service"]: b["last_job"] for b in body["bindings"]}
    assert (jobs["management"]["id"], jobs["management"]["outcome"]) == (
        str(rolled_back),
        "rolled_back",
    )
    assert (jobs["sslvpn"]["id"], jobs["sslvpn"]["status"]) == (str(running), "running")
    assert [t["name"] for t in body["targets"]] == ["fw1"]
    assert body["targets"][0]["binding_count"] == 2
    assert body["sites"] == [{"id": str(world.site1.id), "name": "DC1"}]

    response = await admin.get(f"/api/topology/certificates/{world.on_site2}")
    [binding] = response.json()["bindings"]
    assert (binding["target_name"], binding["last_job"]) == ("fw2", None)
    assert response.json()["sites"] == [{"id": str(world.site2.id), "name": "DC2"}]

    # Reads are not audited (M1a).
    assert len(await factory.audit()) == audits


async def test_certificate_view_scope(make_client: ClientFactory, world: World) -> None:
    url = f"/api/topology/certificates/{world.shared}"
    # The shared certificate is readable in Site 2, but its targets are in Site 1.
    site2 = await as_user(make_client, "site2-admin")
    response = await site2.get(url)
    assert response.status_code == 200
    assert (response.json()["bindings"], response.json()["targets"]) == ([], [])
    # A Site 2 certificate is not readable in Site 1.
    site1 = await as_user(make_client, "site1-admin")
    assert (await site1.get(f"/api/topology/certificates/{world.on_site2}")).status_code == 404
    beta = await as_user(make_client, "beta-admin")
    assert (await beta.get(url)).status_code == 404
    assert (await beta.get(f"/api/topology/certificates/{uuid.uuid4()}")).status_code == 404
    ro = await as_user(make_client, "acme-ro")
    assert (await ro.get(url)).status_code == 200
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get(url)).status_code == 403


async def test_target_view(make_client: ClientFactory, world: World, factory: Factory) -> None:
    failed = await add_job(
        factory, world.t1_management, minutes_ago=5, outcome=Outcome.FAILED_UNCHANGED
    )
    site1 = await as_user(make_client, "site1-admin")
    response = await site1.get(f"/api/topology/targets/{world.t1}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["target"]["name"], body["target"]["binding_count"]) == ("fw1", 2)
    assert [b["service"] for b in body["bindings"]] == ["management", "sslvpn"]
    assert body["bindings"][0]["last_job"]["id"] == str(failed)
    assert body["bindings"][1]["last_job"] is None
    assert [c["name"] for c in body["certificates"]] == ["shared.example.com"]
    assert body["sites"] == [{"id": str(world.site1.id), "name": "DC1"}]

    for username in ("site2-admin", "beta-admin"):
        client = await as_user(make_client, username)
        assert (await client.get(f"/api/topology/targets/{world.t1}")).status_code == 404
    assert (await site1.get(f"/api/topology/targets/{uuid.uuid4()}")).status_code == 404
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get(f"/api/topology/targets/{world.t1}")).status_code == 403


async def test_target_view_hides_unreadable_certificates(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    """A certificate the caller cannot read gives its name only (as the binding lists do).
    The API never binds one (W2-b), so the row is written directly."""
    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(Binding).where(Binding.id == uuid.UUID(world.t1_sslvpn)))
        assert binding is not None
        binding.certificate_id = uuid.UUID(world.on_site2)
        await db.commit()
    site1 = await as_user(make_client, "site1-admin")
    body = (await site1.get(f"/api/topology/targets/{world.t1}")).json()
    assert [b["certificate_name"] for b in body["bindings"]] == [
        "shared.example.com",
        "site2.example.com",
    ]
    assert [c["name"] for c in body["certificates"]] == ["shared.example.com"]
    admin = await as_user(make_client, "acme-admin")
    body = (await admin.get(f"/api/topology/targets/{world.t1}")).json()
    assert [c["name"] for c in body["certificates"]] == [
        "shared.example.com",
        "site2.example.com",
    ]


def pairs(body: dict[str, list[dict[str, str]]]) -> list[tuple[str, str, str]]:
    return [(b["certificate_name"], b["target_name"], b["service"]) for b in body["bindings"]]


async def test_overview(make_client: ClientFactory, world: World, factory: Factory) -> None:
    """Every readable binding by certificate name, target name and service (owner request
    2026-12-13), with the newest push job and the certificates, targets and Sites drawn."""
    failed = await add_job(
        factory, world.t2_management, minutes_ago=5, outcome=Outcome.FAILED_UNCHANGED
    )
    admin = await as_user(make_client, "acme-admin")
    audits = len(await factory.audit())
    response = await admin.get("/api/topology/overview")
    assert response.status_code == 200, response.text
    body = response.json()
    assert pairs(body) == [
        ("shared.example.com", "fw1", "management"),
        ("shared.example.com", "fw1", "sslvpn"),
        ("site2.example.com", "fw2", "management"),
    ]
    assert (body["total"], body["limit"]) == (3, 200)
    assert body["bindings"][2]["last_job"]["id"] == str(failed)
    assert [c["name"] for c in body["certificates"]] == ["shared.example.com", "site2.example.com"]
    assert sorted((t["name"], t["binding_count"]) for t in body["targets"]) == [
        ("fw1", 2),
        ("fw2", 1),
    ]
    assert [s["name"] for s in body["sites"]] == ["DC1", "DC2"]
    # Reads are not audited (M1a).
    assert len(await factory.audit()) == audits


async def test_overview_scope(make_client: ClientFactory, world: World) -> None:
    """Targets through their Site, certificates through read_filter, other tenants see none."""
    site1 = await as_user(make_client, "site1-admin")
    body = (await site1.get("/api/topology/overview")).json()
    assert pairs(body) == [
        ("shared.example.com", "fw1", "management"),
        ("shared.example.com", "fw1", "sslvpn"),
    ]
    assert body["total"] == 2
    site2 = await as_user(make_client, "site2-admin")
    body = (await site2.get("/api/topology/overview")).json()
    assert pairs(body) == [("site2.example.com", "fw2", "management")]
    assert [t["name"] for t in body["targets"]] == ["fw2"]
    beta = await as_user(make_client, "beta-admin")
    body = (await beta.get("/api/topology/overview")).json()
    assert (body["bindings"], body["certificates"], body["targets"], body["total"]) == (
        [],
        [],
        [],
        0,
    )
    ro = await as_user(make_client, "acme-ro")
    assert (await ro.get("/api/topology/overview")).json()["total"] == 3
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get("/api/topology/overview")).status_code == 403


async def test_overview_limit_and_unreadable_certificates(
    make_client: ClientFactory, world: World, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the limit only the first bindings come back, ``total`` still counts all; a bound
    certificate the caller cannot read gives its name only."""
    monkeypatch.setattr("app.api.routes.topology.OVERVIEW_LIMIT", 2)
    admin = await as_user(make_client, "acme-admin")
    body = (await admin.get("/api/topology/overview")).json()
    assert (len(body["bindings"]), body["total"], body["limit"]) == (2, 3, 2)
    assert [t["name"] for t in body["targets"]] == ["fw1"]
    monkeypatch.undo()

    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(Binding).where(Binding.id == uuid.UUID(world.t1_sslvpn)))
        assert binding is not None
        binding.certificate_id = uuid.UUID(world.on_site2)
        await db.commit()
    site1 = await as_user(make_client, "site1-admin")
    body = (await site1.get("/api/topology/overview")).json()
    assert pairs(body) == [
        ("shared.example.com", "fw1", "management"),
        ("site2.example.com", "fw1", "sslvpn"),
    ]
    assert [c["name"] for c in body["certificates"]] == ["shared.example.com"]
