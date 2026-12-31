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
from app.models import Binding, Certificate, CertVersion, PushJob, Target
from app.push.run import PushDeps
from app.vault import Vault
from tests import cert_fixtures as cf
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


async def test_fortiadc_creates_the_group_and_removes_it(
    make_client: ClientFactory,
    world: World,
    adc: FakeFortiADC,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """M5 WP-4b (S-6), WP-4c (T-1..T-5): the client SSL profile uses the built-in group. The
    group is offered, created by the push, and gone again when the binding is removed."""
    adc.root.profiles[PROFILE] = BUILT_IN_GROUP
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    certificate_id = response.json()["certificate"]["id"]
    target_id = await pinned_target(admin, world, adc)
    target_url = f"/api/targets/{target_id}"
    # T-3: the target has no switch.
    assert (await admin.get(target_url)).json()["params"] == {}
    response = await admin.patch(target_url, json={"params": {"create_group": True}})
    assert response.status_code == 422, response.text

    response = await admin.post(f"{target_url}/inventory")
    assert response.status_code == 200, response.text
    found = response.json()["inventory"]["scopes"]["cert_group"]
    [option] = [o for o in found if o["used_by"] == [VIRTUAL_SERVER] and not o["unsupported"]]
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
    binding_id = response.json()["id"]
    response = await admin.post(push_url(binding_id), json={})
    assert response.json()["outcome"] == "success", response.text
    # A renewal since: what was there before is still the built-in group, not our certificate.
    async with sessionmaker() as db:
        first = await db.get(PushJob, response.json()["id"])
        assert first is not None
        assert first.result is not None
        values = {
            c.key: getattr(first, c.key)
            for c in PushJob.__table__.columns
            if c.key not in ("id", "created_at", "result")
        }
        previous = first.result["uploaded"] | {"service": "cert_group", "fingerprint": None}
        db.add(PushJob(**values, result=first.result | {"previous": previous}))
        await db.commit()
    assert adc.root.profiles[PROFILE] == group
    assert adc.root.local[adc.member(group=group)["local_cert"]].comments == MARKER

    removal_url = f"/api/bindings/{binding_id}/removal"
    other = await as_user(make_client, "beta-admin")
    assert (await other.get(removal_url)).status_code == 404
    assert (await other.post(f"/api/bindings/{binding_id}/remove")).status_code == 404
    await admin.post(f"{target_url}/inventory")
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("restore", True, None)
    assert (check["restore_object"], check["restore_group"]) == (FACTORY, BUILT_IN_GROUP)

    # A certificate for another name was added to the group by hand: nothing is taken away.
    # The built-in group does not have it.
    key = cf.ec_key()
    leaf = cf.make_cert("shop.example.org", key.public_key(), issuer_key=key)
    adc.add_local("by-hand", leaf, key)
    adc.root.groups[group].members["2"] = member("by-hand", default=False)
    await admin.post(f"{target_url}/inventory")
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"]) == ("restore", False)
    assert check["reason"] == "group_shared"
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "failed_unchanged", response.text
    assert adc.root.profiles[PROFILE] == group
    assert set(adc.root.groups[group].members) == {"1", "2"}
    del adc.root.groups[group].members["2"]
    del adc.root.local["by-hand"]

    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert adc.root.profiles[PROFILE] == BUILT_IN_GROUP
    assert group not in adc.root.groups
    assert adc.root.local == {}
    async with sessionmaker() as db:
        assert await db.get(Binding, binding_id) is None
    actions = [entry.action for entry in await factory.audit()]
    assert "binding.delete" in actions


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
    services = ["management", "cert_group", "server_ssl", "dns_tls"]
    assert (kind["kind"], kind["services"]) == ("fortiadc", services)
    assert kind["management_service"] == "management"
    assert kind["remove_when_unused"] == ["cert_group", "dns_tls", "server_ssl"]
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
    # A refused request is named (2026-12-29: a lab unit refused the read).
    adc.refuse["GET", "system_ha/status"] = -37
    response = await admin.post(inventory_url)
    assert (response.status_code, response.json()["detail"]) == (
        502,
        {"code": "device_rejected", "reason": "permission denied: GET system_ha/status"},
    )
    adc.refuse.clear()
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

    before = adc.member()["local_cert"]
    response = await admin.post(push_url(member_binding), json={})
    job = response.json()
    assert (job["outcome"], job["scope"]) == ("success", SCOPE), response.text
    # WP-4j: the job and the binding say which virtual servers that is, and the read which
    # certificate of the library is there.
    assert job["usage"]["used_by"] == [VIRTUAL_SERVER]
    [bound] = (await admin.get(url)).json()
    assert bound["usage"]["used_by"] == [VIRTUAL_SERVER]
    # WP-4l: where it listens and whether its client SSL profile requires SNI.
    for usage in (job["usage"], bound["usage"]):
        assert usage["addresses"] == [f"127.0.0.1:{adc.service_port}"]
        assert usage["client_sni"] == [False]
    assert (await admin.get(inventory_url)).json()["certificates"] == []
    [known] = (await admin.post(inventory_url)).json()["certificates"]
    assert (known["object_name"], known["certificate_id"], known["version_no"]) == (
        adc.member()["local_cert"],
        certificate_id,
        1,
    )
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

    # The member: WP-4c offers what it used before the push. Taken off by hand since, the
    # certificate is only deleted (T-6).
    removal_url = f"/api/bindings/{member_binding}/removal"
    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("restore", True, None)
    assert (check["restore_object"], check["restore_group"]) == (before, None)
    adc.member().update(member(FACTORY))
    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("unused", True, None)
    response = await admin.post(f"/api/bindings/{member_binding}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert (adc.root.local, adc.root.ca_groups) == ({}, {})
    async with sessionmaker() as db:
        assert await db.get(Binding, member_binding) is None

    for entry in await factory.audit():
        assert TOKEN not in str(entry.details)
    assert all(authorized for _, _, _, authorized in adc.requests)
