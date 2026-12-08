"""Push jobs (M4 WP-2b): "push now", the worker's push_run with the built-in agent, the
stored results, locking after rollback_failed, the one automatic retry, lost jobs, delayed
cleanup, the job records' Site scope, and that no secret leaves the vault except into the
agent's message.

The agent runs in-process with WP-1's fake Connector and a TLS "device" on 127.0.0.1.
"""

import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import AnyJob, Fault, JobType, Outcome, ResultMessage
from app.connectors.base import DEVICE_AUTH_FAILED, DEVICE_UNREACHABLE, ConnectorError
from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.egress.client import InlineEgressClient
from app.models import (
    AuditResult,
    Binding,
    Certificate,
    PushJob,
    PushJobStep,
    Role,
    Site,
    Target,
    Tenant,
)
from app.models.push import PushJobType, PushStatus, PushTrigger
from app.push import sweep
from app.push.run import CHANNEL_ERROR, PushDeps, run_push
from app.vault import Vault
from tests.agent_fixtures import Device, FakeConnector, Versions, allow_all, make_agent
from tests.cert_api_helpers import bundle, create, hierarchy, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

TOKEN = "crx-push-token-5b1e2d"


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


FAKE = DeviceDefinition(
    kind=FakeConnector.kind,
    default_port=443,
    services=("management",),
    credential=FakeCredential,
    postcheck_first_wait=0,
    postcheck_intervals=(0.0, 0.0),
)


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    dev = Device(tmp_path, versions)
    async with dev.serve():
        yield dev


@pytest.fixture
def connector(device: Device) -> FakeConnector:
    return FakeConnector(device)


@pytest.fixture
def deps(
    app: FastAPI,
    vault: Vault,
    settings: Settings,
    connector: FakeConnector,
    egress: InlineEgressClient,
) -> PushDeps:
    registry = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=registry)
    push_deps = PushDeps(
        sessionmaker=app.state.resources.sessionmaker,
        vault=vault,
        settings=settings,
        devices=registry,
        channel=LocalChannel(
            make_agent(
                connector,
                policy=AgentPolicy(
                    blocked=allow_all, job_types=frozenset({JobType.PUSH, JobType.CLEANUP})
                ),
            )
        ),
    )
    egress.push_deps = push_deps
    return push_deps


@dataclass
class World:
    acme: Tenant
    beta: Tenant
    site1: Site
    site2: Site
    beta_site: Site


@pytest.fixture
async def world(factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    beta_site = await factory.site(beta, "Beta DC")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("site2-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site2)])
    await factory.user("acme-op", tenant=acme, roles=[(Role.OPERATOR, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1, site2, beta_site)


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


@dataclass
class Setup:
    admin: AsyncClient
    target_id: str
    binding_id: str
    certificate_id: str
    version_id: str


async def setup_binding(
    make_client: ClientFactory,
    world: World,
    device: Device,
    sessionmaker: async_sessionmaker[AsyncSession],
    *,
    credential: bool = True,
) -> Setup:
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(Certificate.id == certificate_id)
        )
    assert version_id is not None
    response = await admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "dev1",
            "kind": FAKE.kind,
            "host": "device.example",
            "ip": "127.0.0.1",
            "port": device.port,
        },
    )
    assert response.status_code == 201, response.text
    target_id = response.json()["id"]
    if credential:
        response = await admin.put(
            f"/api/targets/{target_id}/credential", json={"credential": {"token": TOKEN}}
        )
        assert response.status_code == 204, response.text
    response = await admin.post(
        f"/api/targets/{target_id}/bindings",
        json={
            "service": "management",
            "certificate_id": certificate_id,
            "confirm": device.confirm(),
        },
    )
    assert response.status_code == 201, response.text
    return Setup(admin, target_id, response.json()["id"], certificate_id, str(version_id))


async def job_row(sessionmaker: async_sessionmaker[AsyncSession], job_id: str) -> PushJob:
    async with sessionmaker() as db:
        job = await db.get(PushJob, uuid.UUID(job_id))
        assert job is not None
        return job


async def binding_row(sessionmaker: async_sessionmaker[AsyncSession], binding_id: str) -> Binding:
    async with sessionmaker() as db:
        binding = await db.get(Binding, uuid.UUID(binding_id))
        assert binding is not None
        return binding


def push_url(binding_id: str) -> str:
    return f"/api/bindings/{binding_id}/push"


# --- push now, end to end -------------------------------------------------------------------


async def test_push_success(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    op = await as_user(make_client, "acme-op")
    response = await op.post(push_url(s.binding_id), json={})
    assert response.status_code == 202, response.text
    job_id = response.json()["id"]
    assert response.json()["status"] == "done"
    assert response.json()["outcome"] == "success"

    # The queue carried the job's id and the trace id, nothing else.
    assert egress.push_calls == [{"id": job_id, "trace_id": egress.push_calls[0]["trace_id"]}]

    job = await job_row(sessionmaker, job_id)
    assert (job.job_type, job.trigger, job.attempt) == (PushJobType.PUSH, PushTrigger.MANUAL, 1)
    assert (job.status, job.outcome, job.code) == (PushStatus.DONE, Outcome.SUCCESS, None)
    assert str(job.version_id) == s.version_id
    assert job.post_fingerprint is not None
    assert job.pre_fingerprint != job.post_fingerprint
    assert (job.target_name, job.target_kind, job.service) == ("dev1", "fake", "management")
    # The Connector got the decrypted credential.
    [seen] = connector.seen_credential
    assert json.loads(seen) == {"token": TOKEN}

    binding = await binding_row(sessionmaker, s.binding_id)
    assert str(binding.current_version_id) == s.version_id
    assert binding.observed_fingerprint == job.post_fingerprint
    assert binding.observed_at is not None

    detail = (await op.get(f"/api/push-jobs/{job_id}")).json()
    # WP-4b: the history shows the certificate's name and the version number.
    assert (detail["certificate_name"], detail["version_no"]) == ("www.example.com", 1)
    [listed] = (await op.get("/api/push-jobs")).json()["items"]
    assert (listed["certificate_name"], listed["version_no"]) == ("www.example.com", 1)
    assert [step["step"] for step in detail["steps"]] == [
        "policy",
        "precheck",
        "read_binding",
        "upload",
        "bind",
        "commit",
        "postcheck",
    ]
    assert detail["result"]["outcome"] == "success"
    assert detail["result"]["uploaded"]["object_name"].startswith("www.example.com-")

    [request] = await factory.audit("push.request")
    assert request.result == AuditResult.SUCCESS
    assert (request.tenant_id, request.site_id) == (world.acme.id, world.site1.id)
    assert request.details["job_id"] == job_id
    [complete] = await factory.audit("push.complete")
    assert complete.result == AuditResult.SUCCESS
    assert (complete.actor_label, complete.object_id) == ("system", job_id)
    assert complete.trace_id == request.trace_id
    assert complete.details["outcome"] == "success"

    # The credential and the private key appear nowhere but in the agent's message.
    async with sessionmaker() as db:
        steps = list(await db.scalars(select(PushJobStep)))
    stored = json.dumps(
        [job.result, [(st.code, st.detail) for st in steps], detail, response.json()]
    )
    for audit in await factory.audit():
        stored += json.dumps(audit.details) + (audit.reason or "")
    assert TOKEN not in stored
    assert "PRIVATE KEY" not in stored


async def test_rolled_back_keeps_binding(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.bind_noop = True
    response = await s.admin.post(push_url(s.binding_id), json={"version_id": s.version_id})
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "rolled_back"
    binding = await binding_row(sessionmaker, s.binding_id)
    assert binding.current_version_id is None
    [complete] = await factory.audit("push.complete")
    assert complete.result == AuditResult.FAILURE
    assert complete.reason is not None


async def test_rollback_failed_locks_target_until_unlocked(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.bind_wrong = True
    connector.rollback_noop = True
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "rollback_failed"
    job_id = response.json()["id"]

    target = (await s.admin.get(f"/api/targets/{s.target_id}")).json()
    assert (target["lock_code"], target["lock_job_id"]) == ("rollback_failed", job_id)
    [complete] = await factory.audit("push.complete")
    assert complete.details["target_locked"] is True

    # Locked: no push, until someone with target.manage unlocks it with a reason.
    connector.bind_wrong = connector.rollback_noop = False
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert (response.status_code, response.json()["detail"]) == (409, "target_locked")
    unlock = f"/api/targets/{s.target_id}/unlock"
    op = await as_user(make_client, "acme-op")
    assert (await op.post(unlock, json={"reason": "checked"})).status_code == 403
    site2 = await as_user(make_client, "site2-admin")
    assert (await site2.post(unlock, json={"reason": "checked"})).status_code == 404
    site1 = await as_user(make_client, "site1-admin")
    assert (await site1.post(unlock, json={"reason": " "})).status_code == 422
    response = await site1.post(unlock, json={"reason": "restored by hand on the console"})
    assert response.status_code == 200, response.text
    assert response.json()["locked_at"] is None
    response = await site1.post(unlock, json={"reason": "again"})
    assert (response.status_code, response.json()["detail"]) == (409, "target_not_locked")

    audits = await factory.audit("target.unlock")
    assert [(a.result, a.reason) for a in audits] == [
        (AuditResult.FAILURE, "forbidden"),
        (AuditResult.FAILURE, "not_found"),
        (AuditResult.SUCCESS, None),
        (AuditResult.FAILURE, "target_not_locked"),
    ]
    ok = audits[2]
    assert ok.details["reason"] == "restored by hand on the console"
    assert (ok.details["lock_cause"], ok.details["lock_job_id"]) == ("rollback_failed", job_id)

    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "success"


async def test_channel_failure_is_unconfirmed(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    class Broken:
        async def submit(self, job: AnyJob) -> ResultMessage:
            raise RuntimeError("agent gone")

    egress.push_deps = replace(deps, channel=Broken())
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert (response.json()["outcome"], response.json()["code"]) == ("unconfirmed", CHANNEL_ERROR)
    binding = await binding_row(sessionmaker, s.binding_id)
    assert binding.current_version_id is None


async def test_faults_only_through_the_worker_function(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={"faults": ["skip_rollback"]})
    assert response.status_code == 422
    egress.run_pushes = False
    response = await s.admin.post(push_url(s.binding_id), json={})
    job_id = response.json()["id"]
    # A lab caller may pass faults; the agent refuses them while fault injection is off.
    result = await run_push(
        deps, {"id": job_id, "trace_id": None}, faults=[Fault.POSTCHECK_MISMATCH]
    )
    assert result == {"status": "done", "outcome": "rejected"}
    job = await job_row(sessionmaker, job_id)
    assert job.code == "fault_injection_disabled"
    # A job that is no longer queued is not run twice.
    assert await run_push(deps, {"id": job_id}) == {"status": "skipped"}
    assert await run_push(deps, {"id": job_id, "faults": []}) == {"status": "invalid"}


# --- refusals, mutual exclusion and W2-h ------------------------------------------------------


async def test_refusals_and_one_job_per_target(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    # Another certificate's version.
    other = await create(s.admin, "other.example.com", upload=bundle(hierarchy())[1])
    assert other.status_code == 201, other.text
    async with sessionmaker() as db:
        other_version = str(
            await db.scalar(
                select(Certificate.current_version_id).where(
                    Certificate.id == other.json()["certificate"]["id"]
                )
            )
        )
    response = await s.admin.post(push_url(s.binding_id), json={"version_id": other_version})
    assert (response.status_code, response.json()["detail"]) == (422, "push_version_not_found")

    egress.run_pushes = False
    first = await s.admin.post(push_url(s.binding_id), json={})
    assert first.status_code == 202
    assert first.json()["status"] == "queued"
    second = await s.admin.post(push_url(s.binding_id), json={})
    assert (second.status_code, second.json()["detail"]) == (409, "push_in_progress")
    # W2-h: no deleting while a job is queued or running.
    response = await s.admin.delete(f"/api/bindings/{s.binding_id}")
    assert (response.status_code, response.json()["detail"]) == (409, "push_in_progress")
    response = await s.admin.delete(f"/api/targets/{s.target_id}")
    assert (response.status_code, response.json()["detail"]) == (409, "push_in_progress")

    await run_push(deps, {"id": first.json()["id"]})
    assert (await s.admin.delete(f"/api/targets/{s.target_id}")).status_code == 204
    # The record outlives the target, with its name.
    job = await job_row(sessionmaker, first.json()["id"])
    assert job.target_name == "dev1"

    reasons = [(a.result, a.reason) for a in await factory.audit("push.request")]
    assert (AuditResult.FAILURE, "push_version_not_found") in reasons
    assert (AuditResult.FAILURE, "push_in_progress") in reasons


async def test_queue_down_closes_the_job(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    egress.queue_down = True
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.status_code == 503
    async with sessionmaker() as db:
        [job] = list(await db.scalars(select(PushJob)))
    assert (job.status, job.outcome) == (PushStatus.DONE, Outcome.REJECTED)
    # Not left blocking the target.
    egress.queue_down = False
    assert (await s.admin.post(push_url(s.binding_id), json={})).status_code == 202


async def test_missing_credential_and_unknown_kind(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    app: FastAPI,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker, credential=False)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert (response.status_code, response.json()["detail"]) == (422, "target_credential_missing")
    app.state.resources = replace(app.state.resources, devices=DeviceRegistry())
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert (response.status_code, response.json()["detail"]) == (422, "target_kind_unknown")


# --- scope -----------------------------------------------------------------------------------


async def test_scope(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={})
    job_id = response.json()["id"]

    async def listed(client: AsyncClient, **params: str) -> list[str]:
        response = await client.get("/api/push-jobs", params=params)
        assert response.status_code == 200, response.text
        assert response.json()["total"] == len(response.json()["items"])
        return [j["id"] for j in response.json()["items"]]

    for name in ("acme-admin", "site1-admin", "acme-ro", "acme-op"):
        client = await as_user(make_client, name)
        assert await listed(client) == [job_id]
        assert (await client.get(f"/api/push-jobs/{job_id}")).status_code == 200
    assert await listed(s.admin, binding_id=s.binding_id, outcome="success") == [job_id]
    assert await listed(s.admin, target_id=s.target_id, status="done") == [job_id]
    assert await listed(s.admin, certificate_id=s.certificate_id, job_type="push") == [job_id]
    assert await listed(s.admin, outcome="rolled_back") == []
    for name in ("site2-admin", "beta-admin"):
        client = await as_user(make_client, name)
        assert await listed(client) == []
        assert (await client.get(f"/api/push-jobs/{job_id}")).status_code == 404
        assert (await client.post(push_url(s.binding_id), json={})).status_code == 404
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get("/api/push-jobs")).status_code == 403
    assert (await auditor.get(f"/api/push-jobs/{job_id}")).status_code == 403
    readonly = await as_user(make_client, "acme-ro")
    assert (await readonly.post(push_url(s.binding_id), json={})).status_code == 403


# --- retry, lost jobs, cleanup -----------------------------------------------------------------


async def collect() -> tuple[list[uuid.UUID], Any]:
    queued: list[uuid.UUID] = []

    async def enqueue(job_id: uuid.UUID, trace_id: str | None) -> None:
        queued.append(job_id)

    return queued, enqueue


async def test_temporary_failure_is_retried_once(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.fail["upload"] = ConnectorError(DEVICE_UNREACHABLE)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert (response.json()["outcome"], response.json()["code"]) == (
        "failed_unchanged",
        DEVICE_UNREACHABLE,
    )
    first = await job_row(sessionmaker, response.json()["id"])
    assert first.next_retry_at is not None
    delay = first.next_retry_at - first.finished_at  # type: ignore[operator]
    assert delay == timedelta(minutes=60)

    queued, enqueue = await collect()
    # Not due yet.
    assert (await sweep.sweep(deps, enqueue)).retried == []
    later = replace(deps, clock=lambda: datetime.now(UTC) + timedelta(minutes=61))
    report = await sweep.sweep(later, enqueue)
    assert report.retried == queued
    [retry_id] = queued
    retry = await job_row(sessionmaker, str(retry_id))
    assert (retry.trigger, retry.retry_of, retry.attempt) == (PushTrigger.RETRY, first.id, 2)
    assert (await job_row(sessionmaker, str(first.id))).next_retry_at is None
    [audit] = await factory.audit("push.retry")
    assert (audit.result, audit.object_id) == (AuditResult.SUCCESS, str(retry_id))

    # The retry fails again: no third attempt.
    await run_push(deps, {"id": str(retry_id)})
    retry = await job_row(sessionmaker, str(retry_id))
    assert (retry.outcome, retry.next_retry_at) == (Outcome.FAILED_UNCHANGED, None)


async def test_permanent_failure_is_not_retried(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.fail["upload"] = ConnectorError(DEVICE_AUTH_FAILED)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "failed_unchanged"
    assert (await job_row(sessionmaker, response.json()["id"])).next_retry_at is None


async def test_retry_dropped_when_target_locked(
    make_client: ClientFactory,
    world: World,
    device: Device,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    connector.fail["upload"] = ConnectorError(DEVICE_UNREACHABLE)
    await s.admin.post(push_url(s.binding_id), json={})
    async with sessionmaker() as db:
        await db.execute(
            update(Target)
            .where(Target.id == uuid.UUID(s.target_id))
            .values(locked_at=datetime.now(UTC), lock_code="rollback_failed")
        )
        await db.commit()
    queued, enqueue = await collect()
    later = replace(deps, clock=lambda: datetime.now(UTC) + timedelta(minutes=61))
    report = await sweep.sweep(later, enqueue)
    assert (report.retried, report.retry_dropped, queued) == ([], 1, [])
    [audit] = await factory.audit("push.retry")
    assert (audit.result, audit.reason) == (AuditResult.FAILURE, "target_locked")


async def test_lost_and_never_started_jobs(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    egress.run_pushes = False
    queued_id = (await s.admin.post(push_url(s.binding_id), json={})).json()["id"]
    queued, enqueue = await collect()
    soon = replace(deps, clock=lambda: datetime.now(UTC) + timedelta(minutes=10))
    assert (await sweep.sweep(soon, enqueue)).not_started == 0
    later = replace(deps, clock=lambda: datetime.now(UTC) + timedelta(minutes=31))
    report = await sweep.sweep(later, enqueue)
    assert (report.lost, report.not_started) == (0, 1)
    job = await job_row(sessionmaker, queued_id)
    assert (job.outcome, job.code) == (Outcome.REJECTED, sweep.NOT_STARTED)

    running_id = (await s.admin.post(push_url(s.binding_id), json={})).json()["id"]
    async with sessionmaker() as db:
        await db.execute(
            update(PushJob)
            .where(PushJob.id == uuid.UUID(running_id))
            .values(status=PushStatus.RUNNING, started_at=datetime.now(UTC))
        )
        await db.commit()
    report = await sweep.sweep(later, enqueue)
    assert (report.lost, report.not_started) == (1, 0)
    job = await job_row(sessionmaker, running_id)
    assert (job.outcome, job.code, job.next_retry_at) == (
        Outcome.UNCONFIRMED,
        sweep.WORKER_LOST,
        None,
    )
    lost = [a for a in await factory.audit("push.complete") if a.reason == sweep.WORKER_LOST]
    assert len(lost) == 1
    assert queued == []


async def test_delayed_cleanup(
    make_client: ClientFactory,
    world: World,
    device: Device,
    versions: Versions,
    connector: FakeConnector,
    deps: PushDeps,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    # An object from an even older push, which the cleanup should remove.
    device.add("older-1", [versions.old, versions.pki.inter], versions.old_key)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "success"
    push_id = uuid.UUID(response.json()["id"])

    queued, enqueue = await collect()
    assert await sweep.schedule_cleanups(deps, enqueue) == []
    async with sessionmaker() as db:
        await db.execute(
            update(PushJob)
            .where(PushJob.id == push_id)
            .values(finished_at=datetime.now(UTC) - timedelta(days=31))
        )
        await db.commit()
    created = await sweep.schedule_cleanups(deps, enqueue)
    assert created == queued
    [cleanup_id] = created
    job = await job_row(sessionmaker, str(cleanup_id))
    assert (job.job_type, job.trigger, job.version_id) == (
        PushJobType.CLEANUP,
        PushTrigger.SCHEDULE,
        uuid.UUID(s.version_id),
    )
    [scheduled] = await factory.audit("cleanup.schedule")
    assert scheduled.details["last_push_id"] == str(push_id)
    # Not again while (or after) this cleanup exists.
    assert await sweep.schedule_cleanups(deps, enqueue) == []

    assert await run_push(deps, {"id": str(cleanup_id)}) == {
        "status": "done",
        "outcome": "success",
    }
    job = await job_row(sessionmaker, str(cleanup_id))
    assert job.result is not None
    assert job.result["deleted"] == ["older-1"]
    assert "older-1" not in device.objects
    assert "old-object" in device.objects  # the previous version is kept
    [done] = await factory.audit("cleanup.complete")
    assert (done.result, done.details["deleted"]) == (AuditResult.SUCCESS, ["older-1"])
    assert await sweep.schedule_cleanups(deps, enqueue) == []
