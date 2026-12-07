"""Trust store API, worker job and scheduler (M3 WP-1).

Decisions: M3-Q01 W1 (the worker downloads), M3-Q02 P1 (five platforms), M3-Q03 S1 (CCADB /
AOSP, weekly update, upload, versions), AUTH-WP-1 (fields, permissions: view with cert.read,
change with platform settings.manage). Downloads are answered by respx; the test resolver sends
every name to the test address.
"""

import base64
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import respx
from httpx import AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit.log import verify_chain
from app.core.config import Settings
from app.egress.client import (
    AUTH_QUEUE,
    TRUSTSTORE_JOB_NAME,
    ArqEgressClient,
    InlineEgressClient,
)
from app.egress.errors import EgressError
from app.models import (
    AuditResult,
    Role,
    TrustPlatform,
    TrustRefreshResult,
    TrustRoot,
    TrustStoreStatus,
    TrustStoreVersion,
)
from app.scheduler import enqueue_truststore_updates
from app.truststore import refresh
from app.truststore.refresh import SOURCE_URLS, run_truststore_refresh
from app.worker import build_workers
from tests import truststore_fixtures as t
from tests.conftest import EGRESS_TEST_IP, ClientFactory
from tests.helpers import Factory, login

MOZ = TrustPlatform.MOZILLA


def _pinned(url: str) -> str:
    parts = urlsplit(url)
    return url.replace(f"{parts.scheme}://{parts.hostname}", f"{parts.scheme}://{EGRESS_TEST_IP}")


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    # Every request must match a route: an unexpected connection fails the test.
    with respx.mock(assert_all_called=False) as mock:
        yield mock


def serve(
    router: respx.MockRouter, platform: TrustPlatform, content: bytes, code: int = 200
) -> respx.Route:
    route = router.get(_pinned(SOURCE_URLS[platform]))
    route.mock(return_value=httpx.Response(code, content=content))
    return route


def moz_list(*names: str) -> bytes:
    return t.ccadb_csv(MOZ, [t.ccadb_row(MOZ, t.root(n)) for n in names])


@dataclass
class World:
    root: AsyncClient
    tadmin: AsyncClient
    readonly: AsyncClient
    auditor: AsyncClient


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    tenant = await factory.tenant("T")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("tadmin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("reader", tenant=tenant, roles=[(Role.READONLY, None)])
    await factory.user("aud", tenant=tenant, roles=[(Role.AUDITOR, None)])
    clients = []
    for name in ("root", "tadmin", "reader", "aud"):
        client = make_client()
        await login(client, name)
        clients.append(client)
    return World(*clients)


async def _platform(client: AsyncClient, platform: TrustPlatform) -> dict[str, Any]:
    body = (await client.get("/api/trust-stores")).json()
    return next(p for p in body["platforms"] if p["platform"] == platform.value)


# --- viewing -------------------------------------------------------------------------------


async def test_list_shows_five_platforms(world: World) -> None:
    response = await world.root.get("/api/trust-stores")
    assert response.status_code == 200
    body = response.json()
    assert [p["platform"] for p in body["platforms"]] == [
        "microsoft",
        "apple",
        "chrome",
        "mozilla",
        "android",
    ]
    assert body["auto_update"] is True
    assert body["can_manage"] is True
    assert all(p["active"] is None and p["version_count"] == 0 for p in body["platforms"])
    assert body["platforms"][3]["source_url"] == SOURCE_URLS[MOZ]


async def test_customer_accounts_can_view_but_not_manage(world: World) -> None:
    for client in (world.tadmin, world.readonly):
        response = await client.get("/api/trust-stores")
        assert response.status_code == 200
        assert response.json()["can_manage"] is False
        assert (await client.get("/api/trust-stores/mozilla/versions")).status_code == 200


async def test_auditor_cannot_view(world: World) -> None:
    assert (await world.auditor.get("/api/trust-stores")).status_code == 403
    assert (await world.auditor.get("/api/trust-stores/mozilla/versions")).status_code == 403


async def test_unknown_platform(world: World) -> None:
    assert (await world.root.get("/api/trust-stores/java/versions")).status_code == 422


# --- update now (worker job) ---------------------------------------------------------------


async def test_refresh_downloads_and_activates(
    world: World, router: respx.MockRouter, factory: Factory, egress: InlineEgressClient
) -> None:
    route = serve(router, MOZ, moz_list("A", "B"))
    response = await world.root.post("/api/trust-stores/mozilla/refresh")
    assert response.status_code == 202
    assert route.called
    # The request carries no URL: the worker takes it from its own table.
    assert egress.truststore_calls[0]["platform"] == "mozilla"
    assert set(egress.truststore_calls[0]) == {"platform", "requested_by", "trace_id"}

    platform = await _platform(world.root, MOZ)
    assert platform["active"]["root_count"] == 2
    assert platform["active"]["source"] == "online"
    assert platform["last_result"] == "created"
    assert platform["refresh_pending"] is False

    (versions,) = [(await world.root.get("/api/trust-stores/mozilla/versions")).json()]
    assert len(versions) == 1
    assert versions[0]["created_by"] == "root"
    assert versions[0]["source_ref"] == SOURCE_URLS[MOZ]
    roots = (
        await world.readonly.get(f"/api/trust-stores/mozilla/versions/{versions[0]['id']}/roots")
    ).json()
    assert sorted(r["subject"] for r in roots) == ["CN=A", "CN=B"]
    assert roots[0]["attrs"]["Mozilla Status"] == "Included"

    (requested,) = await factory.audit("truststore.refresh")
    (updated,) = await factory.audit("truststore.update")
    assert (requested.actor_label, requested.result) == ("root", AuditResult.SUCCESS)
    assert (updated.actor_label, updated.result) == ("root", AuditResult.SUCCESS)
    # The worker's record is linked to the request by its trace id.
    assert updated.trace_id == requested.trace_id == response.headers["X-Trace-Id"]
    assert updated.details["result"] == "created"
    assert updated.details["root_count"] == 2
    assert updated.tenant_id is None


async def test_unchanged_list_is_not_stored_again(
    world: World, router: respx.MockRouter, factory: Factory
) -> None:
    content = moz_list("A")
    serve(router, MOZ, content)
    await world.root.post("/api/trust-stores/mozilla/refresh")
    await world.root.post("/api/trust-stores/mozilla/refresh")
    platform = await _platform(world.root, MOZ)
    assert platform["version_count"] == 1
    assert platform["last_result"] == "unchanged"
    results = [r.details["result"] for r in await factory.audit("truststore.update")]
    assert results == ["created", "unchanged"]


async def test_new_list_replaces_the_active_version_and_shares_roots(
    world: World, router: respx.MockRouter, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    a, b = t.root("A"), t.root("B")
    route = serve(router, MOZ, t.ccadb_csv(MOZ, [t.ccadb_row(MOZ, a)]))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    route.mock(
        return_value=httpx.Response(
            200, content=t.ccadb_csv(MOZ, [t.ccadb_row(MOZ, a), t.ccadb_row(MOZ, b)])
        )
    )
    await world.root.post("/api/trust-stores/mozilla/refresh")
    versions = (await world.root.get("/api/trust-stores/mozilla/versions")).json()
    assert [(v["root_count"], v["is_active"]) for v in versions] == [(2, True), (1, False)]
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(TrustRoot)) == 2


async def test_download_failure_is_recorded(
    world: World, router: respx.MockRouter, factory: Factory
) -> None:
    serve(router, MOZ, b"", code=500)
    response = await world.root.post("/api/trust-stores/mozilla/refresh")
    assert response.status_code == 202
    platform = await _platform(world.root, MOZ)
    assert (platform["last_result"], platform["last_error_code"]) == (
        "failed",
        "truststore_http_error",
    )
    assert platform["active"] is None
    (record,) = await factory.audit("truststore.update")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "truststore_http_error")


async def test_unusable_list_keeps_the_active_version(
    world: World, router: respx.MockRouter, factory: Factory
) -> None:
    route = serve(router, MOZ, moz_list("A"))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    route.mock(return_value=httpx.Response(200, content=b"not,a,report\n"))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    platform = await _platform(world.root, MOZ)
    assert platform["version_count"] == 1
    assert platform["active"]["root_count"] == 1
    assert (platform["last_result"], platform["last_error_code"]) == (
        "failed",
        "truststore_format",
    )


async def test_download_size_cap_follows_the_setting(
    world: World, router: respx.MockRouter
) -> None:
    assert (
        await world.root.patch("/api/settings", json={"truststore_max_bytes": 1_048_576})
    ).status_code == 200
    serve(router, MOZ, b"x" * (1_048_576 + 1))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    platform = await _platform(world.root, MOZ)
    assert platform["last_error_code"] == "truststore_too_large"


async def test_refresh_needs_system_admin(world: World, factory: Factory) -> None:
    response = await world.tadmin.post("/api/trust-stores/mozilla/refresh")
    assert response.status_code == 403
    (record,) = await factory.audit("truststore.refresh")
    assert (record.actor_label, record.result, record.reason) == (
        "tadmin",
        AuditResult.FAILURE,
        "forbidden",
    )
    assert await factory.audit("truststore.update") == []


async def test_queue_unavailable(
    world: World, factory: Factory, egress: InlineEgressClient
) -> None:
    egress.queue_down = True
    response = await world.root.post("/api/trust-stores/mozilla/refresh")
    assert response.status_code == 503
    assert response.json()["detail"] == "egress_unavailable"
    (record,) = await factory.audit("truststore.refresh")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "egress_unavailable")
    platform = await _platform(world.root, MOZ)
    assert platform["refresh_pending"] is False
    assert platform["refresh_requested_at"] is None


async def test_pending_until_the_worker_answers(
    world: World,
    egress: InlineEgressClient,
    monkeypatch: pytest.MonkeyPatch,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async def queued_only(*_: Any) -> None:
        return None

    monkeypatch.setattr(egress, "enqueue_truststore_refresh", queued_only)
    assert (await world.root.post("/api/trust-stores/mozilla/refresh")).status_code == 202
    assert (await _platform(world.root, MOZ))["refresh_pending"] is True
    # A request older than the queue's expiry is not pending any more (the job was dropped).
    async with sessionmaker() as db:
        await db.execute(
            update(TrustStoreStatus).values(
                refresh_requested_at=datetime.now(UTC) - timedelta(hours=2)
            )
        )
        await db.commit()
    assert (await _platform(world.root, MOZ))["refresh_pending"] is False


# --- upload --------------------------------------------------------------------------------


def _upload_body(content: bytes) -> dict[str, str]:
    return {"content": base64.b64encode(content).decode()}


async def test_upload_creates_a_version(world: World, factory: Factory) -> None:
    response = await world.root.post(
        "/api/trust-stores/mozilla/upload", json=_upload_body(moz_list("A", "B"))
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["result"], body["root_count"]) == ("created", 2)
    versions = (await world.root.get("/api/trust-stores/mozilla/versions")).json()
    assert (versions[0]["source"], versions[0]["source_ref"]) == ("upload", "upload")
    (record,) = await factory.audit("truststore.upload")
    assert record.result is AuditResult.SUCCESS
    assert record.details["root_count"] == 2
    assert record.details["source"] == "upload"


async def test_upload_android_archive(world: World) -> None:
    content = t.android_archive([t.root("A1"), t.root("A2"), t.root("A3")])
    response = await world.root.post("/api/trust-stores/android/upload", json=_upload_body(content))
    assert response.status_code == 200, response.text
    assert response.json()["root_count"] == 3


async def test_upload_same_content_is_unchanged(world: World) -> None:
    content = moz_list("A")
    await world.root.post("/api/trust-stores/mozilla/upload", json=_upload_body(content))
    second = await world.root.post("/api/trust-stores/mozilla/upload", json=_upload_body(content))
    assert second.json()["result"] == "unchanged"
    assert (await _platform(world.root, MOZ))["version_count"] == 1


async def test_upload_invalid_list(world: World, factory: Factory) -> None:
    response = await world.root.post(
        "/api/trust-stores/mozilla/upload", json=_upload_body(b"not,a,report\n1,2,3\n")
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "truststore_format"
    (record,) = await factory.audit("truststore.upload")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "truststore_format")
    assert (await _platform(world.root, MOZ))["version_count"] == 0


async def test_upload_bad_base64(world: World) -> None:
    response = await world.root.post("/api/trust-stores/mozilla/upload", json={"content": "!!"})
    assert response.status_code == 422


async def test_upload_needs_system_admin(world: World, factory: Factory) -> None:
    response = await world.tadmin.post(
        "/api/trust-stores/mozilla/upload", json=_upload_body(moz_list("A"))
    )
    assert response.status_code == 403
    (record,) = await factory.audit("truststore.upload")
    assert (record.actor_label, record.result) == ("tadmin", AuditResult.FAILURE)


# --- switching versions --------------------------------------------------------------------


async def _two_versions(client: AsyncClient) -> tuple[str, str]:
    await client.post("/api/trust-stores/mozilla/upload", json=_upload_body(moz_list("Old")))
    await client.post("/api/trust-stores/mozilla/upload", json=_upload_body(moz_list("New")))
    new, old = (await client.get("/api/trust-stores/mozilla/versions")).json()
    return old["id"], new["id"]


async def test_activate_an_older_version(world: World, factory: Factory) -> None:
    old, new = await _two_versions(world.root)
    response = await world.root.post(f"/api/trust-stores/mozilla/versions/{old}/activate")
    assert response.status_code == 200
    assert response.json()["is_active"] is True
    versions = {
        v["id"]: v["is_active"]
        for v in (await world.root.get("/api/trust-stores/mozilla/versions")).json()
    }
    assert versions == {old: True, new: False}
    (record,) = await factory.audit("truststore.activate")
    assert record.result is AuditResult.SUCCESS
    assert record.details == {"platform": "mozilla", "version_id": old, "previous_version_id": new}


async def test_switched_back_version_stays_when_the_list_is_unchanged(
    world: World, router: respx.MockRouter
) -> None:
    """An administrator's choice holds until the published list really changes."""
    first, second = moz_list("A"), moz_list("B")
    route = serve(router, MOZ, first)
    await world.root.post("/api/trust-stores/mozilla/refresh")
    route.mock(return_value=httpx.Response(200, content=second))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    old, _ = [
        v["id"]
        for v in reversed((await world.root.get("/api/trust-stores/mozilla/versions")).json())
    ]
    await world.root.post(f"/api/trust-stores/mozilla/versions/{old}/activate")
    await world.root.post("/api/trust-stores/mozilla/refresh")
    assert (await _platform(world.root, MOZ))["active"]["id"] == old


async def test_activate_checks_platform_and_existence(world: World) -> None:
    old, _ = await _two_versions(world.root)
    assert (
        await world.root.post(f"/api/trust-stores/apple/versions/{old}/activate")
    ).status_code == 404
    assert (
        await world.root.post(f"/api/trust-stores/mozilla/versions/{uuid.uuid4()}/activate")
    ).status_code == 404
    assert (
        await world.root.get(f"/api/trust-stores/apple/versions/{old}/roots")
    ).status_code == 404


async def test_activate_needs_system_admin(world: World, factory: Factory) -> None:
    old, _ = await _two_versions(world.root)
    response = await world.tadmin.post(f"/api/trust-stores/mozilla/versions/{old}/activate")
    assert response.status_code == 403
    records = await factory.audit("truststore.activate")
    assert [(r.actor_label, r.result) for r in records] == [("tadmin", AuditResult.FAILURE)]


async def test_one_active_version_per_platform(
    world: World, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    old, _ = await _two_versions(world.root)
    await world.root.post(f"/api/trust-stores/mozilla/versions/{old}/activate")
    async with sessionmaker() as db:
        active = await db.scalar(
            select(func.count())
            .select_from(TrustStoreVersion)
            .where(TrustStoreVersion.platform == MOZ, TrustStoreVersion.is_active.is_(True))
        )
    assert active == 1


async def test_audit_chain_intact(
    world: World, router: respx.MockRouter, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    serve(router, MOZ, moz_list("A"))
    await world.root.post("/api/trust-stores/mozilla/refresh")
    await world.tadmin.post("/api/trust-stores/mozilla/refresh")
    async with sessionmaker() as db:
        assert await verify_chain(db)


# --- scheduled runs ------------------------------------------------------------------------


async def test_scheduled_run_records_system_actor(
    egress: InlineEgressClient, router: respx.MockRouter, factory: Factory, app: Any
) -> None:
    serve(router, MOZ, moz_list("A"))
    assert egress.deps is not None
    result = await run_truststore_refresh(egress.deps, {"platform": "mozilla"})
    assert result["result"] == "created"
    (record,) = await factory.audit("truststore.update")
    assert (record.actor_label, record.actor_user_id) == ("system", None)


async def test_scheduled_run_skips_recent_and_disabled(
    egress: InlineEgressClient,
    router: respx.MockRouter,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
    app: Any,
) -> None:
    route = serve(router, MOZ, moz_list("A"))
    assert egress.deps is not None
    await run_truststore_refresh(egress.deps, {"platform": "mozilla"})
    # Checked moments ago: skipped.
    assert (await run_truststore_refresh(egress.deps, {"platform": "mozilla"}))["result"] == (
        refresh.SKIPPED
    )
    assert route.call_count == 1
    # Older than six days: runs again.
    async with sessionmaker() as db:
        await db.execute(
            update(TrustStoreStatus).values(last_checked_at=datetime.now(UTC) - timedelta(days=7))
        )
        await db.commit()
    assert (await run_truststore_refresh(egress.deps, {"platform": "mozilla"}))["result"] == (
        TrustRefreshResult.UNCHANGED.value
    )
    # Automatic updates switched off: never runs, whatever the age.
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    async with sessionmaker() as db:
        await db.execute(
            update(TrustStoreStatus).values(last_checked_at=datetime.now(UTC) - timedelta(days=30))
        )
        await db.commit()
    from app.services.system_settings import save_settings

    async with sessionmaker() as db:
        await save_settings(db, {"truststore_auto_update": False})
        await db.commit()
    assert (await run_truststore_refresh(egress.deps, {"platform": "mozilla"}))["result"] == (
        refresh.SKIPPED
    )
    assert route.call_count == 2


async def test_scheduled_run_retries_after_a_failure(
    egress: InlineEgressClient, router: respx.MockRouter, app: Any
) -> None:
    route = serve(router, MOZ, b"", code=503)
    assert egress.deps is not None
    await run_truststore_refresh(egress.deps, {"platform": "mozilla"})
    route.mock(return_value=httpx.Response(200, content=moz_list("A")))
    assert (await run_truststore_refresh(egress.deps, {"platform": "mozilla"}))["result"] == (
        "created"
    )


async def test_job_rejects_unexpected_payload(egress: InlineEgressClient, app: Any) -> None:
    assert egress.deps is not None
    for payload in (
        {"platform": "java"},
        {"platform": "mozilla", "url": "http://evil.test/"},
        {},
    ):
        with pytest.raises(EgressError) as exc:
            await run_truststore_refresh(egress.deps, payload)
        assert exc.value.code == "egress_not_allowed"


async def test_source_urls_are_fixed_https() -> None:
    assert set(SOURCE_URLS) == set(TrustPlatform)
    assert all(u.startswith("https://") for u in SOURCE_URLS.values())


async def test_scheduler_queues_every_platform() -> None:
    seen: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    class FakeRedis:
        async def enqueue_job(self, name: str, payload: dict[str, Any], **options: Any) -> object:
            seen.append((name, payload, options))
            return object()

    assert await enqueue_truststore_updates(FakeRedis()) == 5  # type: ignore[arg-type]
    assert {p["platform"] for _, p, _ in seen} == {p.value for p in TrustPlatform}
    assert all(name == TRUSTSTORE_JOB_NAME and "requested_by" not in p for name, p, _ in seen)


async def test_scheduler_survives_a_queue_outage() -> None:
    class DownRedis:
        async def enqueue_job(self, *_: Any, **__: Any) -> object:
            raise RedisConnectionError("down")

    assert await enqueue_truststore_updates(DownRedis()) == 0  # type: ignore[arg-type]


def test_worker_registers_the_job(settings: Settings, egress: InlineEgressClient) -> None:
    assert egress.deps is None or egress.deps
    general, auth = build_workers(settings, egress.deps)  # type: ignore[arg-type]
    assert TRUSTSTORE_JOB_NAME in general.functions
    assert TRUSTSTORE_JOB_NAME not in auth.functions
    assert general.functions[TRUSTSTORE_JOB_NAME].max_tries == 1


# --- settings ------------------------------------------------------------------------------


async def test_settings_defaults_and_ranges(world: World, factory: Factory) -> None:
    body = (await world.root.get("/api/settings")).json()
    assert (body["truststore_auto_update"], body["truststore_max_bytes"]) == (True, 8_388_608)
    for value in (1_048_575, 16_777_217):
        response = await world.root.patch("/api/settings", json={"truststore_max_bytes": value})
        assert response.status_code == 422
    response = await world.root.patch(
        "/api/settings", json={"truststore_auto_update": False, "truststore_max_bytes": 16_777_216}
    )
    assert response.status_code == 200
    assert (await world.root.get("/api/trust-stores")).json()["auto_update"] is False
    denied = await world.tadmin.patch("/api/settings", json={"truststore_auto_update": True})
    assert denied.status_code == 403
    records = await factory.audit("settings.update")
    assert [(r.actor_label, r.result) for r in records] == [
        ("root", AuditResult.SUCCESS),
        ("tadmin", AuditResult.FAILURE),
    ]


# --- queue client (M2 carry-over: Valkey down gave 500) -------------------------------------


async def test_client_queue_errors_map_to_unavailable(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = ArqEgressClient(settings)

    async def down() -> None:
        raise RedisConnectionError("Error 111 connecting")

    monkeypatch.setattr(client, "_redis", down)
    with pytest.raises(EgressError) as exc:
        await client.fetch_aia(uuid.uuid4())
    assert exc.value.code == "egress_unavailable"
    with pytest.raises(EgressError) as exc:
        await client.call({"idp_id": str(uuid.uuid4()), "purpose": "oidc_discovery"})
    assert exc.value.code == "sso_idp_unreachable"
    with pytest.raises(EgressError) as exc:
        await client.enqueue_truststore_refresh(MOZ, uuid.uuid4(), "trace")
    assert exc.value.code == "egress_unavailable"


async def test_client_queues_truststore_on_the_general_queue(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    class FakeRedis:
        async def enqueue_job(self, name: str, *args: Any, **options: Any) -> object:
            seen.update(name=name, args=args, options=options)
            return object()

    client = ArqEgressClient(settings)

    async def fake_redis() -> FakeRedis:
        return FakeRedis()

    monkeypatch.setattr(client, "_redis", fake_redis)
    user = uuid.uuid4()
    await client.enqueue_truststore_refresh(MOZ, user, "abc")
    assert seen["name"] == TRUSTSTORE_JOB_NAME
    assert seen["args"] == ({"platform": "mozilla", "requested_by": str(user), "trace_id": "abc"},)
    assert "_queue_name" not in seen["options"]
    assert AUTH_QUEUE not in str(seen)
