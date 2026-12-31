"""FortiGate end to end in the console (M4 WP-6): a ``fortigate`` target created through the
API, its token sealed in the vault, its management certificate read and pinned, then pushed and
removed by the worker's built-in agent with the real Connector against the fake FortiGate."""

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
from app.connectors.fortigate import DEFINITION, FACTORY_CERT, MARKER, FortiGateConnector
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Binding, Certificate, CertVersion, Target
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import allow_all, no_sleep, resolve_local
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.fortigate_fake import HOST, TOKEN, FakeFortiGate
from tests.helpers import Factory
from tests.test_push_jobs import World, as_user, push_url

settings = jobs.settings
world = jobs.world

POLICY = AgentPolicy(
    blocked=allow_all,
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE}),
)


@pytest.fixture
async def fg(tmp_path: Path) -> AsyncIterator[FakeFortiGate]:
    fake = FakeFortiGate(tmp_path)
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
            connectors=ConnectorRegistry([FortiGateConnector(connect_timeout=2.0, timeout=5.0)]),
            policy=POLICY,
            resolver=resolve_local,
            connect_timeout=2.0,
            check_tools=CheckTools(POLICY, resolve_local, 2.0, sleep=no_sleep),
        )
    )
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(agent),
        policy=POLICY,
    )
    egress.push_deps = push_deps
    return push_deps


async def test_fortigate_push_and_remove_end_to_end(
    make_client: ClientFactory,
    world: World,
    fg: FakeFortiGate,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    kinds = (await admin.get("/api/device-kinds")).json()
    assert [k["kind"] for k in kinds] == ["fortigate"]
    assert kinds[0]["management_service"] == "management"
    # M5 WP-3 (W3-e): SSL VPN and authentication go back to Fortinet_Factory.
    assert kinds[0]["removable_services"] == ["auth", "management", "sslvpn"]

    response = await create(admin, "fg100f.example", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "FG100F",
            "kind": "fortigate",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": fg.port,
            "params": {},
        },
    )
    assert response.status_code == 201, response.text
    target_id = response.json()["id"]
    response = await admin.put(
        f"/api/targets/{target_id}/credential", json={"credential": {"api_token": TOKEN}}
    )
    assert response.status_code == 204, response.text
    # Nothing of a FortiGate credential is shown back.
    assert (await admin.get(f"/api/targets/{target_id}")).json()["credential_public"] == {}
    # SSL Check address left empty: the management service checks the target itself (WP-4c).
    response = await admin.post(
        f"/api/targets/{target_id}/bindings",
        json={"service": "management", "certificate_id": certificate_id},
    )
    assert response.status_code == 201, response.text
    binding_id = response.json()["id"]

    # Read and pin the factory certificate.
    response = await admin.post(f"/api/targets/{target_id}/pins/fetch")
    [address] = response.json()["addresses"]
    assert address["fingerprint"] == fg.factory.fingerprint
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [address["fingerprint"]]}
    )
    assert response.status_code == 200

    response = await admin.post(push_url(binding_id), json={})
    assert response.json()["outcome"] == "success", response.text
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == certificate_id)
        )
        new = await db.scalar(
            select(CertVersion.fingerprint_sha256).where(CertVersion.id == version_id)
        )
        target = await db.get(Target, target_id)
    assert fg.serving.fingerprint == new
    assert fg.admin_cert != FACTORY_CERT
    assert fg.local[fg.admin_cert].comments == MARKER
    assert target is not None
    assert target.tls_pins == [new]

    # WP-7 / W6-f: take it off, back to the factory certificate.
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "success", response.text
    assert fg.admin_cert == FACTORY_CERT
    assert fg.serving is fg.factory
    async with sessionmaker() as db:
        target = await db.get(Target, target_id)
        assert await db.get(Binding, binding_id) is None
    assert target is not None
    # M5 WP-4t (T-8): the factory certificate is pinned without a person.
    assert target.tls_pins == [fg.factory.fingerprint]

    for entry in await factory.audit():
        assert TOKEN not in str(entry.details)
    assert all(authorized for _, _, _, authorized in fg.requests)
    assert not any("access_token" in query for _, _, query, _ in fg.requests)
