"""Management certificate pins (M4-Q16) and rollback by re-upload (M4-Q15), WP-5a.

The built-in agent runs in-process with the fake Connector; ``single_slot`` makes it behave
like Proxmox VE (one certificate, overwritten, cannot bind the old one again).
"""

import uuid
from dataclasses import replace
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType, Outcome, ResultMessage
from app.agent.runner import ROLLBACK_UNAVAILABLE
from app.connectors.devices import DeviceRegistry
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Certificate, CertVersion, PushJob, Target
from app.probe.result import NOT_ALLOWED, OK
from app.push.run import PushDeps, finish_job
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import Device, FakeConnector, allow_all, make_agent
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import FAKE, World, as_user, job_row, push_url, setup_binding

# The push tests' fixtures (key upload on, the TLS device, tenants and Sites).
settings = jobs.settings
versions = jobs.versions
device = jobs.device
world = jobs.world

PVE_LIKE = replace(FAKE, management_service="management", rollback_by_reupload=True)
POLICY = AgentPolicy(blocked=allow_all, job_types=frozenset({JobType.PUSH, JobType.CLEANUP}))


@pytest.fixture
def connector(device: Device) -> FakeConnector:
    return FakeConnector(device, single_slot=True)


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
) -> PushDeps:
    registry = DeviceRegistry([PVE_LIKE])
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


async def target_row(sessionmaker: async_sessionmaker[AsyncSession], target_id: str) -> Target:
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(target_id))
        assert target is not None
        return target


async def fingerprint_of(sessionmaker: async_sessionmaker[AsyncSession], version_id: str) -> str:
    async with sessionmaker() as db:
        fp = await db.scalar(
            select(CertVersion.fingerprint_sha256).where(CertVersion.id == uuid.UUID(version_id))
        )
        assert fp is not None
        return fp


async def second_certificate(
    admin: AsyncClient, world: World, sessionmaker: async_sessionmaker[AsyncSession]
) -> tuple[str, str]:
    created = await create(admin, "www2.example.com", [world.site1.id], upload=bundle()[1])
    assert created.status_code == 201, created.text
    certificate_id = created.json()["certificate"]["id"]
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == certificate_id)
        )
    return certificate_id, str(version_id)


# --- rollback by re-upload (M4-Q15) ---------------------------------------------------------


async def test_refused_without_a_copy_unless_accepted(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == (
        "rejected",
        ROLLBACK_UNAVAILABLE,
    )
    assert response.json()["accept_no_rollback"] is False
    assert "upload" not in connector.calls
    assert device.bound == "old-object"

    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["outcome"] == "success"
    assert response.json()["accept_no_rollback"] is True
    job = await job_row(sessionmaker, response.json()["id"])
    assert job.accept_no_rollback
    assert job.result is not None
    assert ResultMessage.model_validate(job.result).warnings == [ROLLBACK_UNAVAILABLE]

    requests = await factory.audit("push.request")
    assert [r.details.get("accept_no_rollback") for r in requests] == [None, True]
    complete = await factory.audit("push.complete")
    assert complete[-1].details["accept_no_rollback"] is True
    assert complete[-1].details["warnings"] == [ROLLBACK_UNAVAILABLE]


async def test_rolled_back_by_uploading_the_previous_version(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    # First push: the device's own certificate has no copy in the vault (accepted).
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["outcome"] == "success"
    first = await fingerprint_of(sessionmaker, s.version_id)

    # Second push, of another certificate, goes wrong: the first one is uploaded again.
    other_id, other_version = await second_certificate(s.admin, world, sessionmaker)
    response = await s.admin.patch(
        f"/api/bindings/{s.binding_id}", json={"certificate_id": other_id}
    )
    assert response.status_code == 200, response.text
    connector.bind_wrong = True
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "rolled_back", response.text
    assert str(response.json()["version_id"]) == other_version
    assert device.fingerprints[device.bound] == first
    job = await job_row(sessionmaker, response.json()["id"])
    assert job.post_fingerprint == first
    assert job.accept_no_rollback is False
    assert "rollback" not in connector.calls


async def test_no_copy_when_the_device_kind_does_not_need_one(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    app: FastAPI,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    # Same fake device, but its definition does not ask for a copy: none is decrypted.
    seen: list[Any] = []

    class Spy(LocalChannel):
        async def submit(self, job: Any) -> ResultMessage:
            seen.append(job.push.rollback_material)
            return await super().submit(job)

    plain = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=plain)
    connector = FakeConnector(device)
    egress.push_deps = replace(
        deps, devices=plain, channel=Spy(make_agent(connector, policy=POLICY))
    )
    s = await setup_binding(make_client, world, device, sessionmaker)
    for _ in range(2):
        response = await s.admin.post(push_url(s.binding_id), json={})
        assert response.json()["outcome"] in {"success", "already_current"}
    assert seen == [None, None]


# --- pins (M4-Q16) --------------------------------------------------------------------------


async def test_pins_follow_the_outcome(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    old = device.fingerprints["old-object"]
    response = await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [old]})
    assert response.status_code == 200, response.text
    new = await fingerprint_of(sessionmaker, s.version_id)

    # Success: the job accepted both, the new one is pinned afterwards.
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["outcome"] == "success"
    assert set(connector.seen_pins) == {(old, new)}
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [new]
    [complete] = await factory.audit("push.complete")
    assert complete.details["tls_pins"] == {"old": [old], "new": [new]}

    # Rolled back: the pins stay.
    other_id, _ = await second_certificate(s.admin, world, sessionmaker)
    await s.admin.patch(f"/api/bindings/{s.binding_id}", json={"certificate_id": other_id})
    connector.bind_wrong = True
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "rolled_back"
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [new]
    assert "tls_pins" not in (await factory.audit("push.complete"))[-1].details


async def test_pins_keep_both_when_the_device_may_present_either(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    old = device.fingerprints["old-object"]
    await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [old]})
    new = await fingerprint_of(sessionmaker, s.version_id)
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    job_id = uuid.UUID(response.json()["id"])

    for outcome, expected in [
        (Outcome.ROLLED_BACK, [old]),
        (Outcome.FAILED_UNCHANGED, [old]),
        (Outcome.ROLLBACK_FAILED, [old, new]),
        (Outcome.UNCONFIRMED, [old, new]),
        (Outcome.SUCCESS, [new]),
    ]:
        async with sessionmaker() as db:
            target = await db.get(Target, uuid.UUID(s.target_id))
            assert target is not None
            target.tls_pins = [old]
            job = await db.get(PushJob, job_id)
            assert job is not None
            await finish_job(
                db,
                job,
                now=job.created_at,
                outcome=outcome,
                code=None,
                result=None,
                trace_id=None,
                devices=deps.devices,
            )
            assert target.tls_pins == expected, outcome
            await db.rollback()


async def test_pins_untouched_for_other_services(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    app: FastAPI,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    plain = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=plain)
    connector = FakeConnector(device)
    egress.push_deps = replace(
        deps, devices=plain, channel=LocalChannel(make_agent(connector, policy=POLICY))
    )
    s = await setup_binding(make_client, world, device, sessionmaker)
    pin = device.fingerprints["old-object"]
    await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [pin]})
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "success"
    assert set(connector.seen_pins) == {(pin,)}
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [pin]


# --- pins API -------------------------------------------------------------------------------


async def test_fetch_and_set_pins(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = f"/api/targets/{s.target_id}"

    response = await s.admin.post(f"{url}/pins/fetch")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["host"], body["port"]) == ("device.example", device.port)
    [address] = body["addresses"]
    assert address["ip"] == "127.0.0.1"
    assert address["result"] == OK
    assert address["fingerprint"] == device.fingerprints["old-object"]
    assert address["subject"]
    assert egress.pins_calls == [{"target_id": s.target_id}]
    # Fetching pins nothing.
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == []
    [fetched] = await factory.audit("target.pins_fetch")
    assert fetched.details["fingerprints"] == [address["fingerprint"]]

    # Colons and upper case are accepted; duplicates are dropped.
    fp = address["fingerprint"]
    colons = ":".join(fp[i : i + 2] for i in range(0, 64, 2)).upper()
    response = await s.admin.put(f"{url}/pins", json={"pins": [colons, fp]})
    assert response.status_code == 200, response.text
    assert response.json()["tls_pins"] == [fp]
    [updated] = await factory.audit("target.pins_update")
    assert updated.details["tls_pins"] == {"old": [], "new": [fp]}

    for bad in (["abc"], ["g" * 64], [f"{i:064x}" for i in range(11)]):
        response = await s.admin.put(f"{url}/pins", json={"pins": bad})
        assert response.status_code == 422, bad
    response = await s.admin.put(f"{url}/pins", json={"pins": []})
    assert response.json()["tls_pins"] == []


async def test_fetch_obeys_the_agent_policy(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    # No CRX_AGENT_DEVICE_NETWORKS: no device may be reached, not even to read its certificate.
    egress.push_deps = replace(deps, policy=None)
    response = await s.admin.post(f"/api/targets/{s.target_id}/pins/fetch")
    assert response.status_code == 200, response.text
    [address] = response.json()["addresses"]
    assert (address["result"], address["fingerprint"]) == (NOT_ALLOWED, None)

    egress.queue_down = True
    response = await s.admin.post(f"/api/targets/{s.target_id}/pins/fetch")
    assert response.status_code == 503


async def test_pins_scope_and_permissions(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = f"/api/targets/{s.target_id}/pins"
    body = {"pins": ["d" * 64]}
    for username, expected in [
        ("acme-op", 403),
        ("acme-ro", 403),
        ("site2-admin", 404),
        ("beta-admin", 404),
    ]:
        client = await as_user(make_client, username)
        assert (await client.put(url, json=body)).status_code == expected, username
        assert (await client.post(f"{url}/fetch")).status_code == expected, username
    site1 = await as_user(make_client, "site1-admin")
    assert (await site1.put(url, json=body)).status_code == 200
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == ["d" * 64]

    failures = [a for a in await factory.audit("target.pins_update") if a.result.value == "failure"]
    assert len(failures) == 4
    fetch_failures = await factory.audit("target.pins_fetch")
    assert len(fetch_failures) == 4
    assert all(a.result.value == "failure" for a in fetch_failures)


async def test_pins_refused_while_a_job_is_active(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    egress.run_pushes = False
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["status"] == "queued"
    response = await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": []})
    assert (response.status_code, response.json()["detail"]) == (409, "push_in_progress")
