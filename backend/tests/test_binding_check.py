"""SSL Check address default, SSL Check state, "SSL Check now", public credential fields and
the registered IP of an IP host (M4 WP-4c, approved 2026-12-09 11:05).

The built-in agent runs in-process with the fake Connector and the TLS "device" on 127.0.0.1
(the push tests' fixtures).
"""

import ipaddress
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType
from app.connectors.devices import DeviceRegistry
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import AuditResult, Binding, Target
from app.probe.result import NOT_ALLOWED, OK
from app.push.check_address import target_address
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import Device, FakeConnector, allow_all, make_agent
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import FAKE, World, as_user, binding_row, push_url, setup_binding
from tests.test_push_pins_rollback import fingerprint_of, target_row

settings = jobs.settings
versions = jobs.versions
device = jobs.device
world = jobs.world
connector = jobs.connector


class UserTokenCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token_id: str | None = Field(default=None, pattern=r"^[a-z]+@[a-z]+![a-z]+$")
    token: SecretStr = Field(min_length=8, max_length=200)


# A device with a management API (like Proxmox VE) and a second service served elsewhere.
MANAGED = replace(
    FAKE,
    services=("management", "web"),
    management_service="management",
    credential=UserTokenCredential,
)
SECRET = "crx-check-secret-9d41"
POLICY = AgentPolicy(blocked=allow_all, job_types=frozenset({JobType.PUSH, JobType.CLEANUP}))


@pytest.fixture
def policy() -> AgentPolicy:
    return POLICY


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
    policy: AgentPolicy,
) -> PushDeps:
    registry = DeviceRegistry([MANAGED])
    app.state.resources = replace(app.state.resources, devices=registry)
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(make_agent(connector, policy=POLICY)),
        policy=policy,
    )
    egress.push_deps = push_deps
    return push_deps


def check_url(binding_id: str) -> str:
    return f"/api/bindings/{binding_id}/check"


async def clear_confirm(admin: AsyncClient, binding_id: str) -> None:
    response = await admin.patch(f"/api/bindings/{binding_id}", json={"confirm": None})
    assert response.status_code == 200, response.text
    assert response.json()["confirm"] is None


async def set_credential(admin: AsyncClient, target_id: str) -> None:
    response = await admin.put(
        f"/api/targets/{target_id}/credential",
        json={"credential": {"token_id": "crx@pve!certrobox", "token": SECRET}},
    )
    assert response.status_code == 204, response.text


async def allow_next_check(sessionmaker: async_sessionmaker[AsyncSession], binding_id: str) -> None:
    async with sessionmaker() as db, db.begin():
        await db.execute(
            update(Binding)
            .where(Binding.id == uuid.UUID(binding_id))
            .values(checked_at=datetime.now(UTC) - timedelta(minutes=5))
        )


# --- SSL Check address default (F-4) ------------------------------------------------------


async def test_empty_address_on_management_checks_the_target(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Left empty on the management service: the push checks the target's own address, before
    and after (not written_unconfirmed), and the binding reads "match"."""
    s = await setup_binding(make_client, world, device, sessionmaker, credential=False)
    await set_credential(s.admin, s.target_id)
    await clear_confirm(s.admin, s.binding_id)
    target = await target_row(sessionmaker, s.target_id)
    [listed] = (await s.admin.get(f"/api/targets/{s.target_id}/bindings")).json()
    assert (
        listed["check_address"]
        == target_address(target)
        == f"device.example@127.0.0.1:{device.port}"
    )
    assert listed["check_state"] == "not_checked"

    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.status_code == 202, response.text
    job = response.json()
    assert job["outcome"] == "success", job
    new = await fingerprint_of(sessionmaker, s.version_id)
    assert (job["pre_fingerprint"], job["post_fingerprint"]) == (
        device.fingerprints["old-object"],
        new,
    )
    binding = await binding_row(sessionmaker, s.binding_id)
    assert (binding.observed_fingerprint, binding.check_result) == (new, OK)
    [listed] = (await s.admin.get(f"/api/certificates/{s.certificate_id}/bindings")).json()
    assert listed["check_state"] == "match"


async def test_empty_address_on_management_rolls_back(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The default address drives the post-check too: when the device keeps serving the old
    certificate, the push rolls back instead of ending written_unconfirmed."""
    s = await setup_binding(make_client, world, device, sessionmaker, credential=False)
    await set_credential(s.admin, s.target_id)
    await clear_confirm(s.admin, s.binding_id)
    connector.bind_noop = True
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "rolled_back", response.json()
    binding = await binding_row(sessionmaker, s.binding_id)
    assert binding.current_version_id is None


async def test_empty_address_elsewhere_is_not_set(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Another service left empty is not checked: "not set", and "SSL Check now" is refused
    (the agent's written_unconfirmed row for no address is covered by the agent tests)."""
    s = await setup_binding(make_client, world, device, sessionmaker, credential=False)
    await set_credential(s.admin, s.target_id)
    response = await s.admin.post(
        f"/api/targets/{s.target_id}/bindings",
        json={"service": "web", "certificate_id": s.certificate_id},
    )
    assert response.status_code == 201, response.text
    web = response.json()
    assert (web["check_address"], web["check_state"]) == (None, "not_set")

    response = await s.admin.post(check_url(web["id"]))
    assert (response.status_code, response.json()["detail"]) == (422, "binding_check_not_set")
    [audit] = await factory.audit("binding.check")
    assert audit.result == AuditResult.FAILURE


# --- SSL Check now (F-6) -------------------------------------------------------------------


async def test_check_now_measures_and_audits(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(check_url(s.binding_id))
    assert response.status_code == 200, response.text
    body = response.json()
    old = device.fingerprints["old-object"]
    # The device presents a certificate that is not a version of the bound one.
    assert (body["observed_fingerprint"], body["check_result"], body["check_state"]) == (
        old,
        OK,
        "mismatch",
    )
    assert egress.check_calls == [{"binding_id": s.binding_id}]
    [audit] = await factory.audit("binding.check")
    assert audit.result == AuditResult.SUCCESS
    assert audit.object_id == s.binding_id
    assert (audit.tenant_id, audit.site_id) == (world.acme.id, world.site1.id)
    assert audit.details["result"] == OK
    assert audit.details["fingerprint"] == old
    assert audit.details["address"] == device.confirm()

    # At most every 30 seconds per binding.
    response = await s.admin.post(check_url(s.binding_id))
    assert (response.status_code, response.json()["detail"]) == (429, "binding_check_too_soon")

    # After a push, the device presents the current version.
    assert (await s.admin.post(push_url(s.binding_id), json={})).status_code == 202
    await allow_next_check(sessionmaker, s.binding_id)
    response = await s.admin.post(check_url(s.binding_id))
    assert response.status_code == 200, response.text
    assert response.json()["check_state"] == "match"


async def test_check_now_unreachable_keeps_the_last_measurement(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    assert (await s.admin.post(check_url(s.binding_id))).status_code == 200
    await allow_next_check(sessionmaker, s.binding_id)
    device.up = False
    response = await s.admin.post(check_url(s.binding_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["check_state"] == "unreachable"
    assert body["check_result"] not in (None, OK)
    assert body["observed_fingerprint"] == device.fingerprints["old-object"]


@pytest.mark.parametrize(
    "policy",
    [AgentPolicy(blocked=lambda ip: True, job_types=frozenset({JobType.PUSH}))],
)
async def test_check_now_follows_the_agent_policy(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Outside CRX_AGENT_DEVICE_NETWORKS (or the platform guard): nothing is connected."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(check_url(s.binding_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["check_result"], body["check_state"]) == (NOT_ALLOWED, "unreachable")
    assert body["observed_fingerprint"] is None


async def test_check_now_scope_and_permissions(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    readonly = await as_user(make_client, "acme-ro")
    assert len((await readonly.get(f"/api/targets/{s.target_id}/bindings")).json()) == 1
    assert (await readonly.post(check_url(s.binding_id))).status_code == 403
    beta = await as_user(make_client, "beta-admin")
    assert (await beta.post(check_url(s.binding_id))).status_code == 404
    site2 = await as_user(make_client, "site2-admin")
    assert (await site2.post(check_url(s.binding_id))).status_code == 404
    assert egress.check_calls == []
    audits = await factory.audit("binding.check")
    assert [a.result for a in audits] == [AuditResult.FAILURE] * 3


# --- public credential fields (F-1) --------------------------------------------------------


async def test_public_credential_fields(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker, credential=False)
    target = (await s.admin.get(f"/api/targets/{s.target_id}")).json()
    assert target["credential_public"] == {}
    await set_credential(s.admin, s.target_id)
    response = await s.admin.get(f"/api/targets/{s.target_id}")
    assert response.json()["credential_public"] == {"token_id": "crx@pve!certrobox"}
    assert SECRET not in response.text
    assert SECRET not in (await s.admin.get("/api/targets")).text
    row = await target_row(sessionmaker, s.target_id)
    assert row.credential_public == {"token_id": "crx@pve!certrobox"}
    [audit] = await factory.audit("target.credential_update")
    assert audit.details["public_fields"] == ["token_id"]
    assert "crx@pve!certrobox" not in str(audit.details)
    assert SECRET not in str(audit.details)


# --- registered IP of an IP host -----------------------------------------------------------


async def test_ip_host_has_no_registered_ip(
    make_client: ClientFactory, world: World, deps: PushDeps
) -> None:
    admin = await as_user(make_client, "acme-admin")
    body = {
        "site_id": str(world.site1.id),
        "name": "pve",
        "kind": MANAGED.kind,
        "host": "10.16.0.249",
        "ip": "10.16.0.249",
    }
    response = await admin.post("/api/targets", json=body)
    assert response.status_code == 201, response.text
    target = response.json()
    assert (target["host"], target["ip"]) == ("10.16.0.249", None)
    response = await admin.post("/api/targets", json={**body, "name": "bad", "ip": "10.16.0.999"})
    assert (response.status_code, response.json()["detail"]) == (422, "target_ip_invalid")

    response = await admin.patch(
        f"/api/targets/{target['id']}", json={"host": "pve.example", "ip": "10.16.0.249"}
    )
    assert response.json()["ip"] == "10.16.0.249"
    response = await admin.patch(f"/api/targets/{target['id']}", json={"host": "10.16.0.250"})
    assert response.status_code == 200, response.text
    assert (response.json()["host"], response.json()["ip"]) == ("10.16.0.250", None)


def test_target_address_formats() -> None:
    def make(host: str, ip: str | None, port: int = 8006) -> Target:
        return Target(host=host, ip=None if ip is None else ipaddress.ip_address(ip), port=port)

    assert target_address(make("10.16.0.249", None)) == "10.16.0.249:8006"
    assert target_address(make("pve.example", "10.16.0.249")) == "pve.example@10.16.0.249:8006"
    assert target_address(make("pve.example", None, 443)) == "pve.example:443"
    assert target_address(make("2001:db8::1", None)) == "[2001:db8::1]:8006"
    assert target_address(make("pve.example", "2001:db8::1")) == "pve.example@[2001:db8::1]:8006"
