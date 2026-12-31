"""FortiWeb end to end in the console (M5 WP-2): a ``fortiweb`` target created through the API,
its login sealed in the vault, its management certificate read and pinned, then a server policy
binding and an SNI binding (each with its scope) pushed by the worker's built-in agent with the
real Connector against the fake FortiWeb."""

import uuid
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
from app.connectors.base import ConnectorRegistry
from app.connectors.devices import DeviceRegistry
from app.connectors.fortiweb import DEFINITION, MARKER, FortiWebConnector
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Binding, Certificate, CertVersion, Target, TargetInventory
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import allow_all, no_sleep, resolve_local
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.fortiweb_fake import (
    FACTORY,
    HOST,
    PASSWORD,
    POLICY,
    SERVICE_HOST,
    SNI_NAME,
    USER,
    FakeFortiWeb,
)
from tests.helpers import Factory
from tests.test_push_jobs import World, as_user, push_url

settings = jobs.settings
world = jobs.world

AGENT_POLICY = AgentPolicy(
    blocked=allow_all,
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE, JobType.DISCOVER}),
)


@pytest.fixture
async def fw(tmp_path: Path) -> AsyncIterator[FakeFortiWeb]:
    fake = FakeFortiWeb(tmp_path)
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
                [FortiWebConnector(connect_timeout=2.0, timeout=5.0, gui_settle=0, gui_poll=0.01)]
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


async def test_fortiweb_policy_and_sni_push_end_to_end(
    make_client: ClientFactory,
    world: World,
    fw: FakeFortiWeb,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    [kind] = (await admin.get("/api/device-kinds")).json()
    assert (kind["kind"], kind["services"]) == ("fortiweb", ["management", "server_policy", "sni"])
    assert kind["management_service"] == "management"
    assert kind["removable_services"] == ["management", "server_policy", "sni"]
    assert kind["remove_when_unused"] == ["server_policy", "sni"]
    assert kind["inventory"] is True

    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FortiWeb-808",
            "kind": "fortiweb",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": fw.port,
            "params": {},
        },
    )
    assert response.status_code == 201, response.text
    target_id = response.json()["id"]
    response = await admin.put(
        f"/api/targets/{target_id}/credential",
        json={"credential": {"username": USER, "password": PASSWORD}},
    )
    assert response.status_code == 204, response.text
    # The user name is shown back (WP-4c); the password never.
    shown = (await admin.get(f"/api/targets/{target_id}")).json()
    assert shown["credential_public"] == {"username": USER}

    # Read and pin the management API's certificate.
    response = await admin.post(f"/api/targets/{target_id}/pins/fetch")
    [address] = response.json()["addresses"]
    assert address["fingerprint"] == fw.management.fingerprint
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [address["fingerprint"]]}
    )
    assert response.status_code == 200

    url = f"/api/targets/{target_id}/bindings"
    # A scope that does not fit the service is refused.
    response = await admin.post(
        url,
        json={
            "service": "server_policy",
            "scope": {"sni": SNI_NAME},
            "certificate_id": certificate_id,
        },
    )
    assert response.status_code == 422, response.text

    response = await admin.post(
        url,
        json={
            "service": "server_policy",
            "scope": {"policy": POLICY},
            "certificate_id": certificate_id,
            "confirm": fw.confirm("policy.example"),
        },
    )
    assert response.status_code == 201, response.text
    policy_binding = response.json()["id"]

    response = await admin.post(push_url(policy_binding), json={})
    job = response.json()
    assert (job["outcome"], job["scope"]) == ("success", {"policy": POLICY}), response.text
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == certificate_id)
        )
        new = await db.scalar(
            select(CertVersion.fingerprint_sha256).where(CertVersion.id == version_id)
        )
        target = await db.get(Target, target_id)
    name = fw.policy["certificate"]
    assert fw.local[name].fingerprint == new
    assert fw.local[name].comment == MARKER
    # Not the management service: the pins stay the management API's own.
    assert target is not None
    assert target.tls_pins == [fw.management.fingerprint]

    # The same certificate on an SNI entry of the same device: the object is reused (W2-e).
    fw.add_sni(SERVICE_HOST, FACTORY)
    response = await admin.post(
        url,
        json={
            "service": "sni",
            "scope": {"sni": SNI_NAME, "domain": SERVICE_HOST},
            "certificate_id": certificate_id,
            "confirm": fw.confirm(SERVICE_HOST),
        },
    )
    assert response.status_code == 201, response.text
    response = await admin.post(push_url(response.json()["id"]), json={})
    assert response.json()["outcome"] == "success", response.text
    assert fw.member()["local-cert"] == name
    assert len(fw.imported) == 1

    # The GUI certificate (W2-j): no scope, checked at the target itself; the pins follow.
    response = await admin.post(
        url, json={"service": "management", "certificate_id": certificate_id}
    )
    assert response.status_code == 201, response.text
    management_binding = response.json()["id"]
    response = await admin.post(push_url(management_binding), json={})
    assert response.json()["outcome"] == "success", response.text
    assert fw.https_certificate in fw.admin_local
    assert fw.gui.fingerprint == new
    async with sessionmaker() as db:
        target = await db.get(Target, target_id)
    assert target is not None
    assert target.tls_pins == [new]

    # WP-7 / W2-f: take it off, back to defaulthttpscert.
    response = await admin.post(f"/api/bindings/{management_binding}/remove")
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "success", response.text
    assert fw.https_certificate == "defaulthttpscert"
    assert fw.gui is fw.factory
    async with sessionmaker() as db:
        target = await db.get(Target, target_id)
        assert await db.get(Binding, management_binding) is None
    assert target is not None
    # M5 WP-4t (T-8): the factory certificate is pinned without a person.
    assert target.tls_pins == [fw.factory.fingerprint]

    for entry in await factory.audit():
        assert PASSWORD not in str(entry.details)
    assert all(authorized for _, _, _, authorized in fw.requests)


# --- M5 WP-2b: reading the device, removing an unused certificate ----------------------------


async def pinned_target(
    admin: AsyncClient, world: World, fw: FakeFortiWeb, params: dict[str, str] | None = None
) -> str:
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FortiWeb-7611",
            "kind": "fortiweb",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": fw.port,
            "params": params or {},
        },
    )
    assert response.status_code == 201, response.text
    target_id = str(response.json()["id"])
    response = await admin.put(
        f"/api/targets/{target_id}/credential",
        json={"credential": {"username": USER, "password": PASSWORD}},
    )
    assert response.status_code == 204, response.text
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [fw.management.fingerprint]}
    )
    assert response.status_code == 200, response.text
    return target_id


async def test_fortiweb_inventory_and_removal_when_unused(
    make_client: ClientFactory,
    world: World,
    fw: FakeFortiWeb,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    target_id = await pinned_target(admin, world, fw)
    inventory_url = f"/api/targets/{target_id}/inventory"

    # Never read yet.
    shown = (await admin.get(inventory_url)).json()
    assert (shown["supported"], shown["read_at"], shown["inventory"]) == (True, None, None)

    # Reading needs target.manage; other tenants do not see the target at all.
    readonly = await as_user(make_client, "acme-ro")
    assert (await readonly.get(inventory_url)).status_code == 200
    assert (await readonly.post(inventory_url)).status_code == 403
    other = await as_user(make_client, "beta-admin")
    assert (await other.get(inventory_url)).status_code == 404
    assert (await other.post(inventory_url)).status_code == 404

    response = await admin.post(inventory_url)
    assert response.status_code == 200, response.text
    read = response.json()
    assert read["read_at"] is not None
    assert [o["scope"] for o in read["inventory"]["scopes"]["server_policy"]] == [
        {"policy": POLICY}
    ]
    assert (await admin.get(inventory_url)).json()["inventory"] == read["inventory"]
    # The refused attempts above are audited as failures; this read as a success.
    audits = await factory.audit("target.discover")
    assert [a.result.value for a in audits] == ["failure", "failure", "success"]
    audit = audits[-1]
    assert audit.details["counts"] == {"scopes": {"server_policy": 1, "sni": 0}, "objects": 0}

    # A device failure is a 502 with the Connector's code and reason, audited as a failure; the
    # last good read stays.
    fw.ha_state = "Secondary"
    response = await admin.post(inventory_url)
    detail = response.json()["detail"]
    assert (response.status_code, detail["code"]) == (502, "device_rejected")
    assert "HA secondary" in detail["reason"]
    fw.ha_state = None
    failed = (await factory.audit("target.discover"))[-1]
    assert (failed.result.value, failed.reason) == ("failure", "device_rejected")
    assert failed.details["device_reason"] == detail["reason"]
    assert (await admin.get(inventory_url)).json()["read_at"] == read["read_at"]

    # Push to the policy, then ask whether deleting the binding could remove the certificate.
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    certificate_id = response.json()["certificate"]["id"]
    response = await admin.post(
        f"/api/targets/{target_id}/bindings",
        json={
            "service": "server_policy",
            "scope": {"policy": POLICY},
            "certificate_id": certificate_id,
            "confirm": fw.confirm("policy.example"),
        },
    )
    binding_id = response.json()["id"]
    response = await admin.post(push_url(binding_id), json={})
    assert response.json()["outcome"] == "success", response.text
    name = fw.policy["certificate"]
    removal_url = f"/api/bindings/{binding_id}/removal"
    assert (await other.get(removal_url)).status_code == 404

    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("unused", False, "still_bound")
    assert check["objects"] == [
        {"name": name, "present": True, "references": 1, "used_by": [POLICY]}
    ]
    # The agent refuses too: nothing changes, the binding stays.
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "rejected", response.text
    assert response.json()["code"] == "remove_still_bound"
    assert name in fw.local

    # Someone switched the policy to another certificate on the device.
    fw.policy.update({"certificate": FACTORY, "intermediate-certificate-group": ""})
    await admin.post(inventory_url)
    check = (await admin.get(removal_url)).json()
    assert (check["removable"], check["reason"]) == (True, None)
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert name not in fw.local
    assert fw.policy["certificate"] == FACTORY
    async with sessionmaker() as db:
        assert await db.get(Binding, binding_id) is None
        row = await db.get(TargetInventory, uuid.UUID(target_id))
    # The removal's own read is kept (before it deleted the certificate).
    assert row is not None
    assert row.read_by is None

    for entry in await factory.audit():
        assert PASSWORD not in str(entry.details)


async def test_inventory_not_offered_while_a_job_runs_or_without_credential(
    make_client: ClientFactory,
    world: World,
    fw: FakeFortiWeb,
    deps: PushDeps,
    egress: InlineEgressClient,
) -> None:
    admin = await as_user(make_client, "acme-admin")
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FortiWeb-no-login",
            "kind": "fortiweb",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": fw.port,
            "params": {},
        },
    )
    target_id = response.json()["id"]
    response = await admin.post(f"/api/targets/{target_id}/inventory")
    assert (response.status_code, response.json()["detail"]) == (
        422,
        "target_credential_missing",
    )
    assert egress.inventory_calls == []


# --- M5 WP-2i: ADOMs (from the documentation, not verified on a device) ----------------------


async def test_fortiweb_adom_binding_end_to_end(
    make_client: ClientFactory,
    world: World,
    fw: FakeFortiWeb,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    adom = "adom-a"
    fw.add_adom(adom)
    fw.serve_adom = adom
    admin = await as_user(make_client, "acme-admin")
    # A-4 (b): the target's ADOM list; a bad name is refused.
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FortiWeb-bad-adom",
            "kind": "fortiweb",
            "host": HOST,
            "params": {"adoms": "bad name"},
        },
    )
    assert response.status_code == 422, response.text
    target_id = await pinned_target(admin, world, fw, {"adoms": f"root, {adom},{adom}"})
    # Kept as typed, without repeats and spaces (WP-2j).
    shown = (await admin.get(f"/api/targets/{target_id}")).json()["params"]
    assert shown == {"adoms": f"root,{adom}"}
    # Cleared: stored and shown as root (WP-2k).
    for sent, stored in (("", "root"), (f"root,{adom}", f"root,{adom}")):
        response = await admin.patch(f"/api/targets/{target_id}", json={"params": {"adoms": sent}})
        assert response.status_code == 200, response.text
        assert response.json()["params"] == {"adoms": stored}

    inventory_url = f"/api/targets/{target_id}/inventory"
    response = await admin.post(inventory_url)
    assert response.status_code == 200, response.text
    assert [o["scope"] for o in response.json()["inventory"]["scopes"]["server_policy"]] == [
        {"policy": POLICY},
        {"policy": POLICY, "adom": adom},
    ]

    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    certificate_id = response.json()["certificate"]["id"]
    url = f"/api/targets/{target_id}/bindings"
    # A-1: root is stored as no ADOM, so it is the same place as a binding without one.
    response = await admin.post(
        url,
        json={
            "service": "server_policy",
            "scope": {"policy": POLICY, "adom": "root"},
            "certificate_id": certificate_id,
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["scope"] == {"policy": POLICY}
    response = await admin.post(
        url,
        json={
            "service": "server_policy",
            "scope": {"policy": POLICY},
            "certificate_id": certificate_id,
        },
    )
    assert response.status_code == 409, response.text

    # The policy of the same name in the ADOM is another place.
    response = await admin.post(
        url,
        json={
            "service": "server_policy",
            "scope": {"policy": POLICY, "adom": adom},
            "certificate_id": certificate_id,
            "confirm": fw.confirm("policy.example"),
        },
    )
    assert response.status_code == 201, response.text
    binding_id = response.json()["id"]
    response = await admin.post(push_url(binding_id), json={})
    job = response.json()
    assert (job["outcome"], job["scope"]) == ("success", {"policy": POLICY, "adom": adom}), job
    name = fw.adoms[adom].policies[POLICY]["certificate"]
    assert fw.local[name].comment == MARKER
    assert fw.policy["certificate"] == FACTORY
    assert set(fw.logins) == {"root", adom}

    # Removal when unused (A-5): the check finds the ADOM's policy in the stored read.
    await admin.post(inventory_url)
    removal_url = f"/api/bindings/{binding_id}/removal"
    check = (await admin.get(removal_url)).json()
    assert (check["removable"], check["reason"]) == (False, "still_bound")
    fw.adoms[adom].policies[POLICY].update(
        {"certificate": FACTORY, "intermediate-certificate-group": ""}
    )
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert name not in fw.local
    async with sessionmaker() as db:
        assert await db.get(Binding, binding_id) is None

    for entry in await factory.audit():
        assert PASSWORD not in str(entry.details)
