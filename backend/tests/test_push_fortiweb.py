"""FortiWeb end to end in the console (M5 WP-2): a ``fortiweb`` target created through the API,
its login sealed in the vault, its management certificate read and pinned, then a server policy
binding and an SNI binding (each with its scope) pushed by the worker's built-in agent with the
real Connector against the fake FortiWeb."""

from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi import FastAPI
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
from app.models import Binding, Certificate, CertVersion, Target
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
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE}),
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
            connectors=ConnectorRegistry([FortiWebConnector(connect_timeout=2.0, timeout=5.0)]),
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
    assert kind["removable_services"] == ["management"]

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
    assert target.tls_pins == []

    for entry in await factory.audit():
        assert PASSWORD not in str(entry.details)
    assert all(authorized for _, _, _, authorized in fw.requests)
