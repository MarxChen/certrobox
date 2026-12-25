"""Cleanups and removals on a target with several bindings (M5 WP-3c, AUTH-WP-3c 2026-12-23).

C-1: a cleanup or removal keeps what the target's other bindings keep (``others_keep`` ->
``also_keep``); C-2: a push without an SSL Check address that the agent read back
(``written_unconfirmed`` + ``binding_verified``, WP-3b) starts the delayed cleanup's wait and
gives what it keeps, like a successful push.

The lab case of 2026-12-23: taking the certificate off SSL VPN deleted the object the
authentication binding kept as its previous one, and the authentication binding (no address)
never had a delayed cleanup.
"""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.protocol import BindingRecord, Outcome, ResultMessage
from app.agent.runner import BINDING_VERIFIED
from app.models import Binding, PushJob, Target
from app.models.push import PushJobType, PushStatus, PushTrigger
from app.push import sweep
from app.push.run import PushDeps, others_keep, run_push
from tests import test_push_jobs as jobs
from tests.agent_fixtures import Device, FakeConnector, Versions
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import World, binding_row, job_row, push_url, setup_binding

settings = jobs.settings
versions = jobs.versions
device = jobs.device
connector = jobs.connector
deps = jobs.deps
world = jobs.world


async def other_binding(
    sessionmaker: async_sessionmaker[AsyncSession], first: Binding, service: str = "web"
) -> Binding:
    """A second binding of the same target (the fake device definition has one service, so
    it is written directly)."""
    async with sessionmaker() as db:
        binding = Binding(
            tenant_id=first.tenant_id,
            target_id=first.target_id,
            service=service,
            certificate_id=first.certificate_id,
        )
        db.add(binding)
        await db.commit()
        await db.refresh(binding)
        return binding


async def add_push(
    sessionmaker: async_sessionmaker[AsyncSession],
    binding: Binding,
    *,
    outcome: Outcome,
    uploaded: str,
    previous: str | None,
    code: str | None = None,
    days_ago: float = 0,
) -> uuid.UUID:
    finished = datetime.now(UTC) - timedelta(days=days_ago)
    async with sessionmaker() as db:
        target = await db.get(Target, binding.target_id)
        assert target is not None
        # The version of a real push of the certificate (the rows only need a valid one).
        version_id = await db.scalar(
            select(PushJob.version_id)
            .where(PushJob.certificate_id == binding.certificate_id)
            .limit(1)
        )
        assert version_id is not None
        result = ResultMessage(
            job_id=uuid.uuid4(),
            outcome=outcome,
            code=code,
            started_at=finished,
            finished_at=finished,
            uploaded=BindingRecord(service=binding.service, object_name=uploaded),
            previous=None
            if previous is None
            else BindingRecord(service=binding.service, object_name=previous),
        )
        job = PushJob(
            tenant_id=binding.tenant_id,
            site_id=target.site_id,
            job_type=PushJobType.PUSH,
            target_id=binding.target_id,
            binding_id=binding.id,
            target_name=target.name,
            target_kind=target.kind,
            service=binding.service,
            certificate_id=binding.certificate_id,
            version_id=version_id,
            status=PushStatus.DONE,
            outcome=outcome,
            code=code,
            trigger=PushTrigger.MANUAL,
            result=result.model_dump(mode="json"),
            created_at=finished,
            finished_at=finished,
        )
        db.add(job)
        await db.commit()
        return job.id


async def test_others_keep(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    assert (await s.admin.post(push_url(s.binding_id), json={})).json()["outcome"] == "success"
    first = await binding_row(sessionmaker, s.binding_id)
    web = await other_binding(sessionmaker, first)
    api = await other_binding(sessionmaker, first, "api")
    # web: last kept push (read back), then a later push whose result is not known.
    await add_push(
        sessionmaker,
        web,
        outcome=Outcome.WRITTEN_UNCONFIRMED,
        code=BINDING_VERIFIED,
        uploaded="web-2",
        previous="web-1",
        days_ago=2,
    )
    await add_push(
        sessionmaker, web, outcome=Outcome.UNCONFIRMED, uploaded="web-3", previous="web-2"
    )
    # api: only a rolled-back push (its object was never used) and an older success.
    await add_push(
        sessionmaker, api, outcome=Outcome.SUCCESS, uploaded="api-1", previous=None, days_ago=3
    )
    await add_push(
        sessionmaker, api, outcome=Outcome.ROLLED_BACK, uploaded="api-x", previous="api-1"
    )

    async with sessionmaker() as db:
        kept = await others_keep(db, first)
        names = sorted(k.object_name or "" for k in kept)
        assert names == ["api-1", "web-1", "web-2", "web-3"]
        # Never the binding's own objects.
        own = await others_keep(db, web)
        assert "web-1" not in {k.object_name for k in own}
        assert "api-1" in {k.object_name for k in own}


async def test_others_keep_stays_in_the_target(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Another target's bindings (same tenant) are not part of it."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    assert (await s.admin.post(push_url(s.binding_id), json={})).json()["outcome"] == "success"
    first = await binding_row(sessionmaker, s.binding_id)
    response = await s.admin.post(
        "/api/targets",
        json={
            "site_id": str(world.site1.id),
            "name": "dev2",
            "kind": "fake",
            "host": "device2.example",
            "ip": "127.0.0.1",
            "port": device.port,
        },
    )
    assert response.status_code == 201, response.text
    async with sessionmaker() as db:
        elsewhere = Binding(
            tenant_id=first.tenant_id,
            target_id=uuid.UUID(response.json()["id"]),
            service="management",
            certificate_id=first.certificate_id,
        )
        db.add(elsewhere)
        await db.commit()
        await db.refresh(elsewhere)
    await add_push(
        sessionmaker, elsewhere, outcome=Outcome.SUCCESS, uploaded="other-target", previous=None
    )
    async with sessionmaker() as db:
        assert await others_keep(db, first) == []


async def test_cleanup_keeps_the_other_bindings_objects(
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
    device.add("older-1", [versions.old, versions.pki.inter], versions.old_key)
    device.add("web-previous", [versions.old, versions.pki.inter], versions.old_key)
    response = await s.admin.post(push_url(s.binding_id), json={})
    assert response.json()["outcome"] == "success"
    push_id = uuid.UUID(response.json()["id"])
    first = await binding_row(sessionmaker, s.binding_id)
    web = await other_binding(sessionmaker, first)
    await add_push(
        sessionmaker,
        web,
        outcome=Outcome.SUCCESS,
        uploaded="web-current",
        previous="web-previous",
    )
    async with sessionmaker() as db:
        await db.execute(
            update(PushJob)
            .where(PushJob.id == push_id)
            .values(finished_at=datetime.now(UTC) - timedelta(days=31))
        )
        await db.commit()
    queued, enqueue = await jobs.collect()
    [cleanup_id] = await sweep.schedule_cleanups(deps, enqueue)
    assert queued == [cleanup_id]
    assert await run_push(deps, {"id": str(cleanup_id)}) == {"status": "done", "outcome": "success"}
    job = await job_row(sessionmaker, str(cleanup_id))
    assert job.result is not None
    assert job.result["deleted"] == ["older-1"]
    assert "web-previous" in device.objects


async def test_a_read_back_push_gets_a_delayed_cleanup(
    make_client: ClientFactory,
    world: World,
    device: Device,
    deps: PushDeps,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """C-2: ``binding_verified`` counts like a success; "written, unconfirmed" without it
    does not."""
    s = await setup_binding(make_client, world, device, sessionmaker)
    first = await binding_row(sessionmaker, s.binding_id)
    unverified = await other_binding(sessionmaker, first, "plain")
    verified = await other_binding(sessionmaker, first, "auth")
    # A version id for the rows: from a real push of the first binding.
    assert (await s.admin.post(push_url(s.binding_id), json={})).json()["outcome"] == "success"
    await add_push(
        sessionmaker,
        unverified,
        outcome=Outcome.WRITTEN_UNCONFIRMED,
        uploaded="plain-2",
        previous="plain-1",
        days_ago=40,
    )
    pushed = await add_push(
        sessionmaker,
        verified,
        outcome=Outcome.WRITTEN_UNCONFIRMED,
        code=BINDING_VERIFIED,
        uploaded="auth-2",
        previous="auth-1",
        days_ago=40,
    )
    async with sessionmaker() as db:
        due = await sweep.due_cleanups(db, deps)
    assert [(b.id, j.id) for b, j in due] == [(verified.id, pushed)]
