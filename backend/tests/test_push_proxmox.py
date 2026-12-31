"""Proxmox VE end to end in the console (M4 WP-5b): a ``proxmox`` target created through the
API, its token sealed in the vault, its management certificate read and pinned, then pushed by
the worker's built-in agent with the real Connector against the fake node."""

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
from app.connectors.proxmox import DEFINITION, ProxmoxConnector
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import Binding, Certificate, CertVersion, Target
from app.push.run import PushDeps
from app.vault import Vault
from tests import test_push_jobs as jobs
from tests.agent_fixtures import allow_all, no_sleep, resolve_local
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.proxmox_fake import HOST, NODE, TOKEN_ID, TOKEN_SECRET, FakePve
from tests.test_push_jobs import World, as_user, push_url

settings = jobs.settings
world = jobs.world

POLICY = AgentPolicy(
    blocked=allow_all,
    job_types=frozenset({JobType.PUSH, JobType.CLEANUP, JobType.REMOVE}),
)


@pytest.fixture
async def pve(tmp_path: Path) -> AsyncIterator[FakePve]:
    fake = FakePve(tmp_path)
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
                [
                    ProxmoxConnector(
                        connect_timeout=2.0, timeout=5.0, reload_poll=0.0, reload_settle=0.0
                    )
                ]
            ),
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


async def test_proxmox_push_end_to_end(
    make_client: ClientFactory,
    world: World,
    pve: FakePve,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin = await as_user(make_client, "acme-admin")
    kinds = (await admin.get("/api/device-kinds")).json()
    assert [k["kind"] for k in kinds] == ["proxmox"]
    assert kinds[0]["management_service"] == "management"

    response = await create(admin, "pve249.example", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "pve249",
            "kind": "proxmox",
            "host": HOST,
            "ip": "127.0.0.1",
            "port": pve.port,
            "params": {"node": NODE},
        },
    )
    assert response.status_code == 201, response.text
    target_id = response.json()["id"]
    response = await admin.put(
        f"/api/targets/{target_id}/credential",
        json={"credential": {"token_id": TOKEN_ID, "token_secret": TOKEN_SECRET}},
    )
    assert response.status_code == 204, response.text
    response = await admin.post(
        f"/api/targets/{target_id}/bindings",
        json={"service": "management", "certificate_id": certificate_id, "confirm": pve.confirm()},
    )
    assert response.status_code == 201, response.text
    binding_id = response.json()["id"]

    # Not pinned yet: the Connector refuses before sending the token.
    response = await admin.post(push_url(binding_id), json={})
    assert (response.json()["outcome"], response.json()["code"]) == (
        "failed_unchanged",
        "device_trust_failed",
    )
    assert pve.requests == []

    # Read and pin the node's certificate.
    response = await admin.post(f"/api/targets/{target_id}/pins/fetch")
    [address] = response.json()["addresses"]
    assert address["fingerprint"] == pve.default.fingerprint
    response = await admin.put(
        f"/api/targets/{target_id}/pins", json={"pins": [address["fingerprint"]]}
    )
    assert response.status_code == 200

    # First push from the node's own certificate: rollback would delete the custom one.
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
        binding = await db.get(Binding, binding_id)
    assert pve.serving.fingerprint == new
    assert target is not None
    assert target.tls_pins == [new]
    assert binding is not None
    assert binding.observed_fingerprint == new

    # Again: already current, through the new pin.
    response = await admin.post(push_url(binding_id), json={})
    assert response.json()["outcome"] == "already_current", response.text

    # The token went only into the Authorization header of the fake node.
    # WP-7: delete the binding and take the certificate off: back to the node's pve-ssl.pem,
    # which is pinned instead of the removed certificate (M5 WP-4t, T-8).
    assert kinds[0]["removable_services"] == ["management"]
    response = await admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.status_code == 202, response.text
    assert (response.json()["outcome"], response.json()["code"]) == ("success", None)
    assert pve.serving.fingerprint == pve.default.fingerprint
    async with sessionmaker() as db:
        target = await db.get(Target, target_id)
        assert await db.get(Binding, binding_id) is None
    assert target is not None
    assert target.tls_pins == [pve.default.fingerprint]

    for entry in await factory.audit():
        assert TOKEN_SECRET not in str(entry.details)
    assert all(authorized for _, _, authorized in pve.requests)
