"""FortiADC end to end in the console (M5 WP-4): a ``fortiadc`` target created through the API, its
token sealed in the vault, its management certificate read and pinned, the group members read
for the binding form, then a member's certificate and the GUI's pushed and taken off again by
the worker's built-in agent with the real Connector against the fake FortiADC."""

from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.confirm import CheckTools
from app.agent.policy import AgentPolicy
from app.agent.protocol import JobType
from app.agent.runner import Agent, AgentDeps
from app.connectors import fortiadc
from app.connectors.base import ConnectorRegistry
from app.connectors.devices import DeviceRegistry
from app.connectors.fortiadc import (
    DEFINITION,
    FACTORY_CERT,
    MARKER,
    FortiADCConnector,
    profile_group_name,
)
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Binding, Certificate, CertVersion, Target
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import allow_all, no_sleep, resolve_local
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.fortiadc_fake import (
    BUILT_IN_GROUP,
    FACTORY,
    GROUP,
    HOST,
    PROFILE,
    ROOT,
    TOKEN,
    VIRTUAL_SERVER,
    FakeFortiADC,
    member,
    spki,
)
from tests.helpers import Factory
from tests.test_push_jobs import World, as_user, push_url

settings = jobs.settings
world = jobs.world

SCOPE = {"group": GROUP, "member": 1, "vdom": ROOT}
AGENT_POLICY = AgentPolicy(
    blocked=allow_all,
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE, JobType.DISCOVER}),
)


@pytest.fixture
async def adc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FakeFortiADC]:
    fake = FakeFortiADC(tmp_path)
    # The fake's own ``Factory`` stands for the one every FortiADC has.
    monkeypatch.setattr(fortiadc, "FACTORY_SPKI", spki(fake.factory.leaf))
    monkeypatch.setattr(fortiadc, "FACTORY_SHA256", fake.factory.fingerprint)
    async with fake.serve():
        yield fake


@pytest.fixture
def deps(app: FastAPI, vault: Vault, settings: Settings, egress: InlineEgressClient) -> PushDeps:
    # No real postcheck waits in tests.
    fast = replace(DEFINITION, postcheck_first_wait=0, postcheck_intervals=(0.0, 0.0))
    registry = DeviceRegistry([fast])
    app.state.resources = replace(app.state.resources, devices=registry)
    agent = Agent(
        AgentDeps(
            connectors=ConnectorRegistry(
                [FortiADCConnector(connect_timeout=2.0, timeout=5.0, gui_settle=0, gui_poll=0.01)]
            ),
            policy=AGENT_POLICY,
            resolver=resolve_local,
            connect_timeout=2.0,
            check_tools=CheckTools(AGENT_POLICY, resolve_local, 2.0, sleep=no_sleep),
        )
    )
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(agent),
        policy=AGENT_POLICY,
    )
    egress.push_deps = push_deps
    return push_deps


async def pinned_target(admin: AsyncClient, world: World, adc: FakeFortiADC) -> str:
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FortiADC-768",
            "kind": "fortiadc",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": adc.port,
            "params": {},
        },
    )
    assert response.status_code == 201, response.text
    target_id = str(response.json()["id"])
    response = await admin.put(
        f"/api/targets/{target_id}/credential", json={"credential": {"api_token": TOKEN}}
    )
    assert response.status_code == 204, response.text
    response = await admin.post(f"/api/targets/{target_id}/pins/fetch")
    [address] = response.json()["addresses"]
    assert address["fingerprint"] == adc.management.fingerprint
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [address["fingerprint"]]}
    )
    assert response.status_code == 200, response.text
    return target_id


async def test_fortiadc_creates_the_group_when_switched_on(
    make_client: ClientFactory,
    world: World,
    adc: FakeFortiADC,
    deps: PushDeps,
    factory: Factory,
) -> None:
    """M5 WP-4b (S-6, S-11): the client SSL profile uses the built-in group; the target's switch
    is off at first, then on."""
    adc.root.profiles[PROFILE] = BUILT_IN_GROUP
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    certificate_id = response.json()["certificate"]["id"]
    target_id = await pinned_target(admin, world, adc)
    target_url = f"/api/targets/{target_id}"
    assert (await admin.get(target_url)).json()["params"] == {"create_group": False}

    async def offered() -> list[dict[str, object]]:
        response = await admin.post(f"{target_url}/inventory")
        assert response.status_code == 200, response.text
        found = response.json()["inventory"]["scopes"]["cert_group"]
        return [o for o in found if o["used_by"] == [VIRTUAL_SERVER] and not o["unsupported"]]

    assert await offered() == []
    # Another tenant cannot switch it on.
    other = await as_user(make_client, "beta-admin")
    switch = {"params": {"create_group": True}}
    assert (await other.patch(target_url, json=switch)).status_code == 404
    response = await admin.patch(target_url, json=switch)
    assert response.status_code == 200, response.text
    assert response.json()["params"] == {"create_group": True}
    [option] = await offered()
    group = profile_group_name(PROFILE)
    assert option["scope"] == {"group": group, "member": 1, "vdom": ROOT}
    assert group not in adc.root.groups

    response = await admin.post(
        f"{target_url}/bindings",
        json={
            "service": "cert_group",
            "scope": option["scope"],
            "certificate_id": certificate_id,
            "confirm": adc.confirm(),
        },
    )
    assert response.status_code == 201, response.text
    response = await admin.post(push_url(response.json()["id"]), json={})
    assert response.json()["outcome"] == "success", response.text
    assert adc.root.profiles[PROFILE] == group
    assert adc.root.local[adc.member(group=group)["local_cert"]].comments == MARKER
    actions = [entry.action for entry in await factory.audit()]
    assert "target.update" in actions


async def test_fortiadc_member_and_gui_end_to_end(
    make_client: ClientFactory,
    world: World,
    adc: FakeFortiADC,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    [kind] = (await admin.get("/api/device-kinds")).json()
    assert (kind["kind"], kind["services"]) == ("fortiadc", ["management", "cert_group"])
    assert kind["management_service"] == "management"
    assert kind["remove_when_unused"] == ["cert_group"]
    assert kind["inventory"] is True

    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    target_id = await pinned_target(admin, world, adc)
    shown = (await admin.get(f"/api/targets/{target_id}")).json()
    assert TOKEN not in str(shown)

    # F-6: the members, for the binding form; other tenants do not see the target at all.
    inventory_url = f"/api/targets/{target_id}/inventory"
    other = await as_user(make_client, "beta-admin")
    assert (await other.post(inventory_url)).status_code == 404
    response = await admin.post(inventory_url)
    assert response.status_code == 200, response.text
    options = {o["scope"]["group"]: o for o in response.json()["inventory"]["scopes"]["cert_group"]}
    assert options[GROUP]["scope"] == SCOPE
    assert options[GROUP]["used_by"] == [VIRTUAL_SERVER]
    assert options[BUILT_IN_GROUP]["unsupported"] == "built_in"

    url = f"/api/targets/{target_id}/bindings"
    response = await admin.post(
        url,
        json={
            "service": "cert_group",
            "scope": {"group": GROUP, "member": 1},
            "certificate_id": certificate_id,
            "confirm": adc.confirm(),
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["scope"] == SCOPE
    member_binding = response.json()["id"]
    # The same place written another way is the same binding.
    response = await admin.post(
        url,
        json={"service": "cert_group", "scope": SCOPE, "certificate_id": certificate_id},
    )
    assert response.status_code == 409, response.text

    response = await admin.post(push_url(member_binding), json={})
    job = response.json()
    assert (job["outcome"], job["scope"]) == ("success", SCOPE), response.text
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == certificate_id)
        )
        new = await db.scalar(
            select(CertVersion.fingerprint_sha256).where(CertVersion.id == version_id)
        )
        target = await db.get(Target, target_id)
    name = adc.member()["local_cert"]
    assert adc.root.local[name].fingerprint == new
    assert adc.root.local[name].comments == MARKER
    # Not the management service: the pins stay the management API's own.
    assert target is not None
    assert target.tls_pins == [adc.factory.fingerprint]

    # The GUI certificate: the same object is used again; the pins follow.
    response = await admin.post(
        url, json={"service": "management", "certificate_id": certificate_id}
    )
    assert response.status_code == 201, response.text
    management_binding = response.json()["id"]
    response = await admin.post(push_url(management_binding), json={})
    assert response.json()["outcome"] == "success", response.text
    assert adc.settings["https-server-cert"] == name
    assert len(adc.imported) == 1
    async with sessionmaker() as db:
        target = await db.get(Target, target_id)
    assert target is not None
    assert target.tls_pins == [new]

    # F-7: take it off, back to ``Factory``; the member's certificate stays.
    response = await admin.post(f"/api/bindings/{management_binding}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert adc.settings["https-server-cert"] == FACTORY_CERT
    assert name in adc.root.local
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [adc.management.fingerprint]}
    )
    assert response.status_code == 200, response.text

    # The member: refused while it uses the certificate, done once it does not.
    removal_url = f"/api/bindings/{member_binding}/removal"
    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("unused", False, "still_bound")
    response = await admin.post(f"/api/bindings/{member_binding}/remove")
    assert (response.json()["outcome"], response.json()["code"]) == (
        "rejected",
        "remove_still_bound",
    )
    adc.member().update(member(FACTORY))
    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["removable"], check["reason"]) == (True, None)
    response = await admin.post(f"/api/bindings/{member_binding}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert (adc.root.local, adc.root.ca_groups) == ({}, {})
    async with sessionmaker() as db:
        assert await db.get(Binding, member_binding) is None

    for entry in await factory.audit():
        assert TOKEN not in str(entry.details)
    assert all(authorized for _, _, _, authorized in adc.requests)
