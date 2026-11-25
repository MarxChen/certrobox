"""audit.read records: controlled by a system setting, deduplicated while paging for 5 minutes."""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from app.audit import access
from app.models import AuditResult, Role
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _reads(factory: Factory) -> list[tuple[AuditResult, dict[str, object]]]:
    return [(r.result, r.details) for r in await factory.audit("audit.read")]


async def test_query_is_recorded_by_default_with_filters(
    root: AsyncClient, factory: Factory
) -> None:
    assert (
        await root.get("/api/audit-logs?action=tenant.create&result=failure")
    ).status_code == 200
    ((result, details),) = await _reads(factory)
    assert result is AuditResult.SUCCESS
    assert details["filters"] == {"action": "tenant.create", "result": "failure"}
    assert details["filter_hash"] == access.filter_hash(details["filters"])  # type: ignore[arg-type]
    (row,) = await factory.audit("audit.read")
    assert row.object_type == "audit_log"
    assert row.actor_label == "root"


async def test_paging_is_recorded_once_and_new_filters_again(
    root: AsyncClient, factory: Factory
) -> None:
    for i in range(4):
        await root.post("/api/tenants", json={"name": f"T{i}"})
    page = (await root.get("/api/audit-logs?limit=1")).json()
    await root.get(f"/api/audit-logs?limit=1&before_id={page['next_before_id']}")
    await root.get("/api/audit-logs?limit=2")
    assert len(await _reads(factory)) == 1

    await root.get("/api/audit-logs?action=tenant.create")
    await root.get("/api/audit-logs?action=tenant.create&limit=5")
    assert len(await _reads(factory)) == 2


async def test_recorded_again_after_window(
    root: AsyncClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    await root.get("/api/audit-logs")
    later = datetime.now(UTC) + access.READ_DEDUP_WINDOW + timedelta(seconds=1)
    monkeypatch.setattr(access, "_now", lambda: later)
    await root.get("/api/audit-logs")
    assert len(await _reads(factory)) == 2


async def test_dedup_is_per_user(
    make_client: ClientFactory, factory: Factory, root: AsyncClient
) -> None:
    await factory.user("aud", roles=[(Role.AUDITOR, None)])
    auditor = make_client()
    await login(auditor, "aud")
    await root.get("/api/audit-logs")
    await auditor.get("/api/audit-logs")
    assert len(await _reads(factory)) == 2


async def test_refused_query_is_recorded_as_failure(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("ro", tenant=tenant, roles=[(Role.READONLY, None)])
    client = make_client()
    await login(client, "ro")
    for _ in range(2):  # failures are never deduplicated
        assert (await client.get("/api/audit-logs?action=x")).status_code == 403
    rows = await factory.audit("audit.read")
    assert [(r.result, r.reason, r.tenant_id) for r in rows] == [
        (AuditResult.FAILURE, "forbidden", tenant.id)
    ] * 2
    assert rows[0].details["filters"] == {"action": "x"}


async def test_setting_off_stops_recording(
    make_client: ClientFactory, factory: Factory, root: AsyncClient
) -> None:
    response = await root.patch("/api/settings", json={"audit_log_read_access": False})
    assert response.status_code == 200
    assert response.json()["audit_log_read_access"] is False
    await root.get("/api/audit-logs?action=a")
    tenant = await factory.tenant("T")
    await factory.user("ro", tenant=tenant, roles=[(Role.READONLY, None)])
    readonly = make_client()
    await login(readonly, "ro")
    assert (await readonly.get("/api/audit-logs")).status_code == 403
    assert await _reads(factory) == []
    # Exports are recorded regardless.
    assert (await root.get("/api/audit-logs/export.csv")).status_code == 200
    assert len(await factory.audit("audit.export")) == 1


async def test_only_system_admin_can_toggle_and_toggling_is_audited(
    make_client: ClientFactory, factory: Factory, root: AsyncClient
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("tadmin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("aud", roles=[(Role.AUDITOR, None)])
    for username in ("tadmin", "aud"):
        client = make_client()
        await login(client, username)
        denied = await client.patch("/api/settings", json={"audit_log_read_access": False})
        assert denied.status_code == 403

    await root.patch("/api/settings", json={"audit_log_read_access": False})
    await root.patch("/api/settings", json={"audit_log_read_access": True})
    rows = await factory.audit("settings.update")
    assert [(r.actor_label, r.result) for r in rows] == [
        ("tadmin", AuditResult.FAILURE),
        ("aud", AuditResult.FAILURE),
        ("root", AuditResult.SUCCESS),
        ("root", AuditResult.SUCCESS),
    ]
    assert rows[2].details == {"changes": {"audit_log_read_access": {"old": True, "new": False}}}
    assert rows[3].details == {"changes": {"audit_log_read_access": {"old": False, "new": True}}}
    assert (await root.get("/api/settings")).json()["audit_log_read_access"] is True


async def test_tenant_auditor_sees_own_tenant_access_records(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("aud", tenant=tenant, roles=[(Role.AUDITOR, None)])
    client = make_client()
    await login(client, "aud")
    await client.get("/api/audit-logs")
    items = (await client.get("/api/audit-logs?include_access_logs=true")).json()["items"]
    # Two different filter sets, so two records, both in the auditor's own tenant.
    assert [i["action"] for i in items if i["action"] == "audit.read"] == ["audit.read"] * 2
    assert all(i["tenant_id"] == str(tenant.id) for i in items)
