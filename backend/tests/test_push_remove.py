"""Delete a binding and take its certificate off the device (M4 WP-7, approved 2026-12-09
11:05, R-a..R-f).

The built-in agent runs in-process with the fake Connector and the TLS "device" on 127.0.0.1
(the push tests' fixtures). The device's ``stranger`` object plays the factory default here.
"""

import uuid
from dataclasses import replace

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType, Outcome
from app.agent.runner import (
    REMOVE_ALREADY_DEFAULT,
    REMOVE_NOT_OURS,
    REMOVE_STILL_SERVED,
    REMOVE_UNVERIFIED_BEFORE,
)
from app.audit.log import SYSTEM_ACTOR
from app.connectors.base import DEVICE_API_ERROR, ConnectorError
from app.connectors.devices import DeviceRegistry
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import AuditResult, Binding, Target
from app.models.push import PushJobType
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import Device, FakeConnector, allow_all, make_agent
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import FAKE, World, as_user, job_row, push_url, setup_binding

settings = jobs.settings
versions = jobs.versions
device = jobs.device
world = jobs.world
connector = jobs.connector

# The management API presents the bound certificate (like Proxmox VE); "web" is a second
# service, also removable.
REMOVABLE = replace(
    FAKE,
    services=("management", "web"),
    management_service="management",
    factory_objects={"management": "stranger", "web": "stranger"},
)
POLICY = AgentPolicy(
    blocked=allow_all,
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE}),
)


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
) -> PushDeps:
    registry = DeviceRegistry([REMOVABLE])
    app.state.resources = replace(app.state.resources, devices=registry)
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(make_agent(connector, policy=POLICY)),
        policy=POLICY,
    )
    egress.push_deps = push_deps
    return push_deps


def remove_url(binding_id: str) -> str:
    return f"/api/bindings/{binding_id}/remove"


async def binding_exists(sessionmaker: async_sessionmaker[AsyncSession], binding_id: str) -> bool:
    async with sessionmaker() as db:
        return await db.get(Binding, uuid.UUID(binding_id)) is not None


async def pins_of(sessionmaker: async_sessionmaker[AsyncSession], target_id: str) -> list[str]:
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(target_id))
        assert target is not None
        return list(target.tls_pins)


async def pushed(admin: AsyncClient, binding_id: str) -> None:
    response = await admin.post(push_url(binding_id), json={})
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "success", response.json()


async def test_remove_success_deletes_binding_and_unpins(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pushed(s.admin, s.binding_id)
    ours = device.fingerprints[device.bound]
    assert await pins_of(sessionmaker, s.target_id) == [ours]

    response = await s.admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text
    body = response.json()
    assert (body["job_type"], body["outcome"], body["code"]) == ("remove", "success", None)
    # The device serves its factory default again; the Connector cleaned up after it.
    assert device.bound == "stranger"
    assert connector.calls[-2:] == ["rollback", "cleanup"]
    assert not await binding_exists(sessionmaker, s.binding_id)
    # M5 WP-4t (T-8): the device's own certificate is pinned instead of the removed one.
    default = device.fingerprints["stranger"]
    assert await pins_of(sessionmaker, s.target_id) == [default]

    job = await job_row(sessionmaker, body["id"])
    assert (job.job_type, job.outcome) == (PushJobType.REMOVE, Outcome.SUCCESS)
    assert job.pre_fingerprint == ours
    assert job.post_fingerprint == device.fingerprints["stranger"]

    [*_, request] = await factory.audit("push.request")
    assert request.result == AuditResult.SUCCESS
    assert request.details["job_type"] == "remove"
    assert request.details["remove_from_device"] is True
    [*_, complete] = await factory.audit("push.complete")
    assert complete.result == AuditResult.SUCCESS
    assert complete.details["job_type"] == "remove"
    assert complete.details["binding_deleted"] is True
    [pinned] = await factory.audit("target.pins_auto")
    assert pinned.details["tls_pins"] == {"old": [ours], "new": [default]}
    assert (pinned.details["trigger"], pinned.details["job_id"]) == ("remove", body["id"])
    [deleted] = await factory.audit("binding.delete")
    assert deleted.result == AuditResult.SUCCESS
    assert deleted.actor_label == SYSTEM_ACTOR
    assert deleted.object_id == s.binding_id
    assert deleted.details["remove_from_device"] is True
    assert deleted.details["job_id"] == body["id"]


async def test_remove_refuses_a_certificate_that_is_not_ours(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The device serves "old-object" (never pushed by the console): nothing is changed."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == ("rejected", REMOVE_NOT_OURS)
    assert device.bound == "old-object"
    assert "rollback" not in connector.calls
    assert await binding_exists(sessionmaker, s.binding_id)


async def test_remove_when_already_default(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    device.bound = "stranger"
    response = await s.admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == (
        "success",
        REMOVE_ALREADY_DEFAULT,
    )
    assert "rollback" not in connector.calls
    assert not await binding_exists(sessionmaker, s.binding_id)


async def test_remove_still_served_is_unconfirmed_and_keeps_binding(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """R-c: no rollback (that would put the certificate back); a person has to look."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pushed(s.admin, s.binding_id)
    ours = device.bound
    connector.rollback_noop = True
    response = await s.admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == (
        "unconfirmed",
        REMOVE_STILL_SERVED,
    )
    assert device.bound == ours
    assert "cleanup" not in connector.calls
    assert await binding_exists(sessionmaker, s.binding_id)
    assert await pins_of(sessionmaker, s.target_id) == [device.fingerprints[ours]]
    [*_, complete] = await factory.audit("push.complete")
    assert complete.result == AuditResult.FAILURE
    assert complete.details["binding_deleted"] is False
    assert not await factory.audit("binding.delete")


async def test_remove_device_error_is_failed_unchanged(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pushed(s.admin, s.binding_id)
    connector.fail["rollback"] = ConnectorError(DEVICE_API_ERROR)
    response = await s.admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == (
        "failed_unchanged",
        DEVICE_API_ERROR,
    )
    assert await binding_exists(sessionmaker, s.binding_id)
    # No automatic retry for removals (W2-d is for pushes).
    job = await job_row(sessionmaker, response.json()["id"])
    assert job.next_retry_at is None


async def test_remove_without_address_is_written_unconfirmed(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """A service with no SSL Check address: removed, not checked; the binding is deleted. The
    fake device does not report fingerprints, so ownership could not be checked (warning)."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(
        f"/api/targets/{s.target_id}/bindings",
        json={"service": "web", "certificate_id": s.certificate_id},
    )
    assert response.status_code == 201, response.text
    web = response.json()["id"]
    response = await s.admin.post(remove_url(web))
    assert response.status_code == 202, response.text
    body = response.json()
    assert (body["outcome"], body["code"]) == ("written_unconfirmed", None)
    detail = (await s.admin.get(f"/api/push-jobs/{body['id']}")).json()
    assert REMOVE_UNVERIFIED_BEFORE in detail["result"]["warnings"]
    assert device.bound == "stranger"
    assert not await binding_exists(sessionmaker, web)
    assert await binding_exists(sessionmaker, s.binding_id)


async def test_remove_refusals(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    app: FastAPI,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    # A service with no factory default registered: 422, nothing queued.
    app.state.resources = replace(
        app.state.resources,
        devices=DeviceRegistry([replace(REMOVABLE, factory_objects={"web": "stranger"})]),
    )
    response = await s.admin.post(remove_url(s.binding_id))
    assert (response.status_code, response.json()["detail"]) == (422, "remove_unsupported")
    app.state.resources = replace(app.state.resources, devices=deps.devices)
    # A locked target: 409.
    async with sessionmaker() as db, db.begin():
        await db.execute(
            update(Target)
            .where(Target.id == uuid.UUID(s.target_id))
            .values(locked_at=Target.created_at, lock_code="rollback_failed")
        )
    response = await s.admin.post(remove_url(s.binding_id))
    assert (response.status_code, response.json()["detail"]) == (409, "target_locked")
    assert await binding_exists(sessionmaker, s.binding_id)


async def test_remove_scope_and_permissions(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """R-e: both target.manage and push.execute for the target's Site."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    for username, expected in (
        ("acme-op", 403),  # push.execute without target.manage
        ("acme-ro", 403),
        ("acme-audit", 403),
        ("site2-admin", 404),
        ("beta-admin", 404),
    ):
        client = await as_user(make_client, username)
        response = await client.post(remove_url(s.binding_id))
        assert response.status_code == expected, (username, response.text)
    failures = [a for a in await factory.audit("push.request") if a.result == AuditResult.FAILURE]
    assert len(failures) == 5
    assert "rollback" not in connector.calls
    assert await binding_exists(sessionmaker, s.binding_id)
    # The Site's own administrator may.
    site_admin = await as_user(make_client, "site1-admin")
    response = await site_admin.post(remove_url(s.binding_id))
    assert response.status_code == 202, response.text


async def test_device_kinds_list_removable_services(
    make_client: ClientFactory, world: World, deps: PushDeps
) -> None:
    admin = await as_user(make_client, "acme-admin")
    [kind] = (await admin.get("/api/device-kinds")).json()
    assert kind["removable_services"] == ["management", "web"]
