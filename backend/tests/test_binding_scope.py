"""A binding's scope (M5 WP-1, AUTH-WP-1 2026-12-15): one device with several of the same
service, told apart by a scope (M5-Q01) such as a FortiGate VDOM.

Covers the device definition's scope formats (W1-e), validation without echoing input, the
unique key (target, service, scope) (W1-b), that a scope cannot change (W1-c), the job's copy of
it (W1-d), audit records, tenant isolation, and that the agent hands it to the Connector as
``TargetInfo.scope`` (M5-Q02). No real device registers a scoped service yet (W1-f): a test-only
definition stands in for the first one (FortiWeb, WP-2).
"""

import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType, TargetSpec
from app.agent.secrets import Secret
from app.connectors.devices import (
    DefinitionError,
    DeviceDefinition,
    DeviceRegistry,
    validate_scope,
)
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import AuditResult, Binding, Certificate, PushJob, Role, Site, Tenant
from app.push.run import PushDeps
from app.vault import Vault
from tests.agent_fixtures import Device, FakeConnector, Versions, allow_all, make_agent
from tests.cert_api_helpers import bundle, create, created_id, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

TOKEN = "crx-scope-token-3c9e1a"
# Searched for in every response and audit record: a rejected scope value is never echoed.
CANARY = "crx-scope-canary-77d2"


class VdomScope(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    vdom: str = Field(pattern=r"^[A-Za-z0-9_-]{1,31}$")


class PolicyScope(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    policy: str
    sni: bool = False


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


SCOPED = DeviceDefinition(
    kind=FakeConnector.kind,
    default_port=443,
    services=("management", "sslvpn"),
    credential=FakeCredential,
    management_service="management",
    scopes={"sslvpn": VdomScope},
    postcheck_first_wait=0,
    postcheck_intervals=(0.0, 0.0),
)


# --- device definitions (W1-e) ----------------------------------------------------------------


def test_validate_scope() -> None:
    assert validate_scope(SCOPED, "sslvpn", {"vdom": "root"}) == {"vdom": "root"}
    # Services without a scope model accept only an empty scope.
    assert validate_scope(SCOPED, "management", {}) == {}
    with pytest.raises(DefinitionError) as exc:
        validate_scope(SCOPED, "management", {"vdom": CANARY})
    assert exc.value.fields == ["vdom"]
    for bad, fields in (
        ({}, ["vdom"]),
        ({"vdom": "a b"}, ["vdom"]),
        ({"vdom": "root", "extra": CANARY}, ["extra"]),
        ({"vdom": 5}, ["vdom"]),
    ):
        with pytest.raises(DefinitionError) as exc:
            validate_scope(SCOPED, "sslvpn", bad)
        assert exc.value.fields == fields
        assert CANARY not in str(exc.value)
    defaults = replace(SCOPED, scopes={"sslvpn": PolicyScope})
    assert validate_scope(defaults, "sslvpn", {"policy": "web1"}) == {
        "policy": "web1",
        "sni": False,
    }
    with pytest.raises(DefinitionError) as exc:
        validate_scope(defaults, "sslvpn", {"policy": "x" * 65})
    assert exc.value.fields == ["policy"]


def test_scope_models_are_checked_when_registered() -> None:
    class Secretive(BaseModel):
        model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

        token: SecretStr

    class Loose(BaseModel):
        vdom: str

    class Optional(BaseModel):
        model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

        vdom: str | None = None

    class Empty(BaseModel):
        model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    for scopes in (
        {"management": VdomScope},  # one set of pins: never a scope
        {"webui": VdomScope},  # not a service of the kind
        {"sslvpn": Secretive},
        {"sslvpn": Loose},
        {"sslvpn": Optional},
        {"sslvpn": Empty},
    ):
        with pytest.raises(ValueError, match="scope"):
            replace(SCOPED, scopes=scopes)


def test_protocol_carries_the_scope() -> None:
    spec = TargetSpec(
        kind="fake", host="h", port=443, credential=Secret(bytearray(b"x")), scope={"vdom": "a"}
    )
    assert spec.scope == {"vdom": "a"}
    # Messages from before M5 WP-1 have no scope.
    old = TargetSpec.model_validate(
        {"kind": "fake", "host": "h", "port": 443, "credential": Secret(bytearray(b"x"))}
    )
    assert old.scope == {}
    for bad in ({str(i): i for i in range(9)}, {"vdom": "x" * 65}, {"vdom": [1]}):
        with pytest.raises(ValidationError):
            TargetSpec(kind="fake", host="h", port=443, credential=Secret(bytearray()), scope=bad)


# --- API ----------------------------------------------------------------------------------------


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    dev = Device(tmp_path, versions)
    async with dev.serve():
        yield dev


@pytest.fixture
def connector(device: Device) -> FakeConnector:
    return FakeConnector(device, offered=("management", "sslvpn"))


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
) -> PushDeps:
    registry = DeviceRegistry([SCOPED])
    app.state.resources = replace(app.state.resources, devices=registry)
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(
            make_agent(
                connector,
                policy=AgentPolicy(blocked=allow_all, job_types=frozenset({JobType.PUSH})),
            )
        ),
    )
    egress.push_deps = push_deps
    return push_deps


@dataclass
class World:
    acme: Tenant
    beta: Tenant
    site1: Site


@pytest.fixture
async def world(factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("acme-op", tenant=acme, roles=[(Role.OPERATOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1)


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def new_target(client: AsyncClient, site: Site, device: Device | None = None) -> str:
    body: dict[str, Any] = {
        "site_id": str(site.id),
        "name": "fw1",
        "kind": SCOPED.kind,
        "host": "device.example",
        "ip": "127.0.0.1",
    }
    if device is not None:
        body["port"] = device.port
    response = await client.post("/api/targets", json=body)
    assert response.status_code == 201, response.text
    target_id: str = response.json()["id"]
    return target_id


async def test_device_kinds_list_scope_schemas(
    make_client: ClientFactory, world: World, deps: PushDeps
) -> None:
    ro = await as_user(make_client, "acme-ro")
    [kind] = (await ro.get("/api/device-kinds")).json()
    assert list(kind["scopes"]) == ["sslvpn"]
    schema = kind["scopes"]["sslvpn"]
    assert schema["required"] == ["vdom"]
    assert schema["properties"]["vdom"]["pattern"] == r"^[A-Za-z0-9_-]{1,31}$"


async def test_bindings_by_scope(
    make_client: ClientFactory, world: World, deps: PushDeps, factory: Factory
) -> None:
    admin = await as_user(make_client, "acme-admin")
    cert = await created_id(admin, "vpn.example.com", [world.site1.id])
    target = await new_target(admin, world.site1)
    url = f"/api/targets/{target}/bindings"

    root_vdom = await admin.post(
        url, json={"service": "sslvpn", "scope": {"vdom": "root"}, "certificate_id": cert}
    )
    assert root_vdom.status_code == 201, root_vdom.text
    assert root_vdom.json()["scope"] == {"vdom": "root"}
    dmz = await admin.post(
        url, json={"service": "sslvpn", "scope": {"vdom": "dmz"}, "certificate_id": cert}
    )
    assert dmz.status_code == 201, dmz.text
    management = await admin.post(url, json={"service": "management", "certificate_id": cert})
    assert management.status_code == 201, management.text
    assert management.json()["scope"] == {}

    cases: list[tuple[dict[str, Any], int, Any]] = [
        # Same service, same scope: taken (W1-b).
        ({"service": "sslvpn", "scope": {"vdom": "root"}}, 409, "binding_service_taken"),
        ({"service": "management"}, 409, "binding_service_taken"),
        (
            {"service": "sslvpn", "scope": {"vdom": "root", "x": CANARY}},
            422,
            {"code": "binding_scope_invalid", "fields": ["x"]},
        ),
        (
            {"service": "sslvpn", "scope": {"vdom": CANARY + " !"}},
            422,
            {"code": "binding_scope_invalid", "fields": ["vdom"]},
        ),
        ({"service": "sslvpn"}, 422, {"code": "binding_scope_invalid", "fields": ["vdom"]}),
        (
            {"service": "management", "scope": {"vdom": "root"}},
            422,
            {"code": "binding_scope_invalid", "fields": ["vdom"]},
        ),
    ]
    for body, code, detail in cases:
        response = await admin.post(url, json={**body, "certificate_id": cert})
        assert (response.status_code, response.json()["detail"]) == (code, detail), body
        assert CANARY not in response.text

    listed = (await admin.get(url)).json()
    assert sorted((b["service"], json.dumps(b["scope"])) for b in listed) == [
        ("management", "{}"),
        ("sslvpn", '{"vdom": "dmz"}'),
        ("sslvpn", '{"vdom": "root"}'),
    ]
    # A scope is fixed once created (W1-c): delete and create another.
    response = await admin.patch(
        f"/api/bindings/{dmz.json()['id']}", json={"scope": {"vdom": "other"}}
    )
    assert response.status_code == 422
    async with factory.sessionmaker() as db:
        stored = await db.get(Binding, uuid.UUID(dmz.json()["id"]))
        assert stored is not None
        assert stored.scope == {"vdom": "dmz"}

    # Another tenant reads neither the bindings nor their scope.
    beta = await as_user(make_client, "beta-admin")
    assert (await beta.get(url)).status_code == 404
    assert (await beta.get(f"/api/certificates/{cert}/bindings")).status_code == 404
    assert (await beta.delete(f"/api/bindings/{dmz.json()['id']}")).status_code == 404

    created = await factory.audit("binding.create")
    successes = [a for a in created if a.result is AuditResult.SUCCESS]
    assert [a.details["scope"] for a in successes] == [{"vdom": "root"}, {"vdom": "dmz"}, {}]
    failures = [a for a in created if a.result is AuditResult.FAILURE]
    assert len(failures) == len(cases)
    for audit in await factory.audit():
        assert CANARY not in json.dumps(audit.details)
        assert CANARY not in (audit.reason or "")

    assert (await admin.delete(f"/api/bindings/{dmz.json()['id']}")).status_code == 204
    # Beta's attempt (404, nothing about the binding) and the deletion itself.
    denied, deleted = await factory.audit("binding.delete")
    assert denied.result is AuditResult.FAILURE
    assert "scope" not in denied.details
    assert deleted.result is AuditResult.SUCCESS
    assert deleted.details["scope"] == {"vdom": "dmz"}


async def test_push_hands_the_scope_to_the_connector(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "vpn.example.com", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    cert = response.json()["certificate"]["id"]
    target = await new_target(admin, world.site1, device)
    response = await admin.put(
        f"/api/targets/{target}/credential", json={"credential": {"token": TOKEN}}
    )
    assert response.status_code == 204, response.text
    response = await admin.post(
        f"/api/targets/{target}/bindings",
        json={
            "service": "sslvpn",
            "scope": {"vdom": "dmz"},
            "certificate_id": cert,
            "confirm": device.confirm(),
        },
    )
    assert response.status_code == 201, response.text
    binding = response.json()["id"]

    op = await as_user(make_client, "acme-op")
    response = await op.post(f"/api/bindings/{binding}/push", json={})
    assert response.status_code == 202, response.text
    job = response.json()
    assert (job["outcome"], job["service"], job["scope"]) == ("success", "sslvpn", {"vdom": "dmz"})
    # The agent handed the binding's scope to the Connector (M5-Q02).
    assert connector.seen_scopes == [{"vdom": "dmz"}]

    async with sessionmaker() as db:
        row = await db.scalar(select(PushJob).where(PushJob.id == uuid.UUID(job["id"])))
        assert row is not None
        assert row.scope == {"vdom": "dmz"}
        version = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == uuid.UUID(cert))
        )
    assert version is not None
    listed = (await op.get("/api/push-jobs")).json()
    assert [j["scope"] for j in listed["items"]] == [{"vdom": "dmz"}]
    [request] = await factory.audit("push.request")
    assert request.details["scope"] == {"vdom": "dmz"}
    [done] = await factory.audit("push.complete")
    assert done.details["scope"] == {"vdom": "dmz"}
