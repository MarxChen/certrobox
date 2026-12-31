"""Force push and automatic pins on the console's side (M5 WP-4t): the request, the records, the
retry, and pinning what a job found on the management interface."""

import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType, Outcome
from app.agent.runner import BINDING_VERIFIED, FORCED_CHECK_FAILED, PINS_UPDATED
from app.audit.log import MASK, SYSTEM_ACTOR
from app.connectors.base import DEVICE_UNREACHABLE, ConnectorError, DeviceInventory, TargetInfo
from app.connectors.devices import DeviceRegistry
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Target
from app.push.inventory import run_inventory_read
from app.push.run import PushDeps
from app.push.sweep import sweep
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import Device, FakeConnector, allow_all, identity, make_agent
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import (
    FAKE,
    Setup,
    World,
    as_user,
    binding_row,
    job_row,
    push_url,
    setup_binding,
)

settings = jobs.settings
versions = jobs.versions
device = jobs.device
world = jobs.world

WEB = "web"
KIND = replace(FAKE, services=("management", WEB), management_service="management")
OLD_PIN = "c" * 64


class Reader(FakeConnector):
    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        self.seen_pins.append(target.tls_pins)
        return DeviceInventory()


@pytest.fixture
def connector(device: Device) -> FakeConnector:
    return Reader(device, offered=("management", WEB), tells="values")


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
) -> PushDeps:
    registry = DeviceRegistry([KIND])
    app.state.resources = replace(app.state.resources, devices=registry)
    policy = AgentPolicy(
        blocked=allow_all,
        job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.DISCOVER}),
    )
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(make_agent(connector, policy=policy)),
        policy=policy,
    )
    egress.push_deps = push_deps
    return push_deps


async def web_binding(s: Setup, device: Device) -> str:
    """A second binding, of a service that is not the management interface."""
    response = await s.admin.post(
        f"/api/targets/{s.target_id}/bindings",
        json={
            "service": WEB,
            "certificate_id": s.certificate_id,
            "confirm": device.confirm(),
        },
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def target_row(sessionmaker: async_sessionmaker[AsyncSession], target_id: str) -> Target:
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(target_id))
        assert target is not None
        return target


async def pin(admin: AsyncClient, s: Setup, *pins: str) -> None:
    response = await admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": list(pins)})
    assert response.status_code == 200, response.text


# --- force push -------------------------------------------------------------------------------


async def test_recorded_with_the_devices_values(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    binding = await web_binding(s, device)
    old = device.leaves["old-object"]
    device.up = False
    response = await s.admin.post(push_url(binding), json={"force": True})
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["force"] is True
    assert (body["outcome"], body["code"]) == ("written_unconfirmed", BINDING_VERIFIED)
    detail = (await s.admin.get(f"/api/push-jobs/{body['id']}")).json()
    new = device.leaves[device.bound]
    assert detail["force"] is True
    assert detail["result"]["previous"]["details"] == identity(old)
    assert detail["result"]["current"]["details"] == identity(new)
    assert detail["result"]["warnings"] == [FORCED_CHECK_FAILED]
    assert str((await binding_row(sessionmaker, binding)).current_version_id) == s.version_id

    [request] = await factory.audit("push.request")
    assert request.details["force"] is True
    assert request.actor_label == "acme-admin"
    [complete] = await factory.audit("push.complete")
    assert complete.details["force"] is True
    after = complete.details["device_after"]
    assert after == {
        "object": device.bound,
        "serial": f"{new.serial_number:x}",
        "sha1": identity(new)["sha1"],
        "spki_sha256": identity(new)["public_key"],
    }
    assert complete.details["device_before"]["serial"] == f"{old.serial_number:x}"
    assert MASK not in str(complete.details)


async def test_ordinary_pushes_record_the_values_too(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    connector.tells = "sha256"
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(await web_binding(s, device)), json={})
    assert (response.json()["outcome"], response.json()["force"]) == ("success", False)
    [complete] = await factory.audit("push.complete")
    assert "force" not in complete.details
    assert complete.details["device_before"] == {
        "object": "old-object",
        "sha256": device.fingerprints["old-object"],
    }
    assert complete.details["device_after"]["sha256"] == device.fingerprints[device.bound]


async def test_not_for_the_management_interface(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={"force": True})
    assert (response.status_code, response.json()["detail"]) == (422, "push_force_unsupported")
    assert connector.calls == []
    [request] = await factory.audit("push.request")
    assert (request.result.value, request.details["force"]) == ("failure", True)


async def test_same_permission_as_any_push(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = push_url(await web_binding(s, device))
    for username, expected in [
        ("acme-ro", 403),
        ("site2-admin", 404),
        ("beta-admin", 404),
        ("acme-op", 202),
    ]:
        client = await as_user(make_client, username)
        response = await client.post(url, json={"force": True})
        assert response.status_code == expected, username


async def test_the_retry_is_forced_as_well(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.fail["read_binding"] = ConnectorError(DEVICE_UNREACHABLE)
    response = await s.admin.post(push_url(await web_binding(s, device)), json={"force": True})
    assert (response.json()["outcome"], response.json()["code"]) == (
        "failed_unchanged",
        DEVICE_UNREACHABLE,
    )
    queued: list[uuid.UUID] = []

    async def enqueue(job_id: uuid.UUID, trace_id: str | None) -> None:
        queued.append(job_id)

    later = datetime.now(UTC) + timedelta(days=1)
    await sweep(replace(deps, clock=lambda: later), enqueue)
    [retry_id] = queued
    assert (await job_row(sessionmaker, str(retry_id))).force is True


# --- automatic pins ---------------------------------------------------------------------------


async def test_a_job_pins_the_changed_certificate(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pin(s.admin, s, OLD_PIN)
    seen, cert = device.fingerprints["old-object"], device.leaves["old-object"]
    response = await s.admin.post(push_url(await web_binding(s, device)), json={})
    assert response.json()["outcome"] == "success", response.text

    target = (await s.admin.get(f"/api/targets/{s.target_id}")).json()
    assert target["tls_pins"] == [seen]
    [info] = target["tls_pin_info"]
    assert (info["source"], info["subject"]) == ("auto", cert.subject.rfc4514_string())
    assert target["tls_pins_auto_at"] is not None
    [audit] = await factory.audit("target.pins_auto")
    assert (audit.actor_label, audit.object_id) == (SYSTEM_ACTOR, s.target_id)
    assert audit.details == {
        "name": "dev1",
        "tls_pins": {"old": [OLD_PIN], "new": [seen]},
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "trigger": "push",
        "job_id": response.json()["id"],
    }
    [complete] = await factory.audit("push.complete")
    assert complete.details["warnings"] == [PINS_UPDATED]

    # T-11: in the bell of those who may see the target, until a person sets the pins.
    for username, expected in [("site1-admin", 1), ("site2-admin", 0), ("beta-admin", 0)]:
        client = await as_user(make_client, username)
        pins = (await client.get("/api/notifications")).json()["pins"]
        assert (len(pins["items"]), pins["total"], pins["unread"]) == (expected,) * 3, username
    pins = (await s.admin.get("/api/notifications")).json()["pins"]
    assert (pins["items"][0]["target_id"], pins["items"][0]["name"]) == (s.target_id, "dev1")
    await s.admin.post("/api/notifications/seen")
    pins = (await s.admin.get("/api/notifications")).json()["pins"]
    assert (pins["total"], pins["unread"]) == (1, 0)
    await pin(s.admin, s, seen)
    assert (await s.admin.get("/api/notifications")).json()["pins"]["total"] == 0


async def test_never_without_a_first_pin_or_at_a_new_address(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """T-9: a target that was never pinned, or whose address changed since."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    binding = await web_binding(s, device)
    await s.admin.post(push_url(binding), json={})
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == []

    await pin(s.admin, s, OLD_PIN)
    url = f"/api/targets/{s.target_id}"
    # Another name for the target changes nothing about its address.
    assert (await s.admin.patch(url, json={"name": "dev1b"})).json()["tls_pins_hold"] is False
    response = await s.admin.patch(url, json={"host": "other.example"})
    assert response.json()["tls_pins_hold"] is True
    device.bound = "old-object"
    connector.seen_pins.clear()
    await s.admin.post(push_url(binding), json={})
    assert set(connector.seen_pins) == {(OLD_PIN,)}
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [OLD_PIN]
    assert await factory.audit("target.pins_auto") == []

    # A person sets the pins: changes are followed again.
    await pin(s.admin, s, OLD_PIN)
    device.bound = "old-object"
    await s.admin.post(push_url(binding), json={})
    target = await target_row(sessionmaker, s.target_id)
    assert target.tls_pins == [device.fingerprints["old-object"]]


async def test_pins_changed_by_a_person_meanwhile_stay(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pin(s.admin, s, OLD_PIN)
    mine = "d" * 64
    channel = deps.channel

    class Meanwhile:
        async def submit(self, message):  # type: ignore[no-untyped-def]
            result = await channel.submit(message)
            assert result.repinned is not None
            await pin(s.admin, s, mine)
            return result

    answer = await run_inventory_read(
        replace(deps, channel=Meanwhile()), {"target_id": s.target_id}
    )
    assert answer["outcome"] == Outcome.SUCCESS.value
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [mine]


async def test_reading_the_device_pins_it_too(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    await pin(s.admin, s, OLD_PIN)
    seen = device.fingerprints["old-object"]
    answer = await run_inventory_read(deps, {"target_id": s.target_id, "trace_id": "t1"})
    assert answer["outcome"] == Outcome.SUCCESS.value
    assert connector.seen_pins == [(OLD_PIN, seen)]
    assert (await target_row(sessionmaker, s.target_id)).tls_pins == [seen]
    [audit] = await factory.audit("target.pins_auto")
    assert (audit.details["trigger"], audit.details["job_id"]) == ("discover", None)
