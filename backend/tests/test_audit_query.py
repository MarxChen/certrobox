"""Audit log query filters, tenant / site names, and the filter-option (scopes) endpoint."""

import uuid

import pytest
from httpx import AsyncClient

from app.audit.log import AuditEntry, append
from app.models import AuditResult, Role
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


async def _seed(factory: Factory, *entries: AuditEntry) -> None:
    async with factory.sessionmaker() as db:
        for entry in entries:
            await append(db, entry)
        await db.commit()


def _entry(action: str, **kw: object) -> AuditEntry:
    return AuditEntry(action=action, result=kw.pop("result", AuditResult.SUCCESS), **kw)  # type: ignore[arg-type]


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _actions(client: AsyncClient, query: str) -> list[str]:
    response = await client.get(f"/api/audit-logs?{query}")
    assert response.status_code == 200, response.text
    return [i["action"] for i in response.json()["items"]]


async def test_new_filters(root: AsyncClient, factory: Factory) -> None:
    tenant = await factory.tenant("T")
    site = await factory.site(tenant, "DC1")
    await _seed(
        factory,
        _entry("x.site", tenant_id=tenant.id, site_id=site.id),
        _entry("x.object", object_type="widget", object_id="w-1"),
        _entry("x.trace", trace_id="trace-123"),
        _entry("y.other"),
    )
    assert await _actions(root, f"site_id={site.id}") == ["x.site"]
    assert await _actions(root, "object_type=widget&object_id=w-1") == ["x.object"]
    assert await _actions(root, "object_id=w-2") == []
    assert await _actions(root, "trace_id=trace-123") == ["x.trace"]
    assert set(await _actions(root, "action_prefix=x.")) == {"x.site", "x.object", "x.trace"}


async def test_actor_prefix_is_case_insensitive_and_escapes_wildcards(
    root: AsyncClient, factory: Factory
) -> None:
    await _seed(
        factory,
        _entry("a.1", actor_label="Alice"),
        _entry("a.2", actor_label="alicia"),
        _entry("a.3", actor_label="a%b"),
        _entry("a.4", actor_label="axb"),
        _entry("a.5", actor_label="a_c"),
    )
    assert set(await _actions(root, "actor=ali")) == {"a.1", "a.2"}
    # "%" and "_" are literal characters, not LIKE wildcards.
    assert await _actions(root, "actor=a%25") == ["a.3"]
    assert await _actions(root, "actor=a_") == ["a.5"]
    # action_prefix escapes too: "a_" must not match "a.1".
    assert await _actions(root, "action_prefix=a_") == []


async def test_access_records_are_hidden_by_default(root: AsyncClient, factory: Factory) -> None:
    await _seed(factory, _entry("audit.export"), _entry("tenant.create"))
    await root.get("/api/audit-logs")  # writes audit.read
    assert "audit.read" not in await _actions(root, "")
    assert "audit.export" not in await _actions(root, "")
    shown = await _actions(root, "include_access_logs=true")
    assert {"audit.read", "audit.export"} <= set(shown)
    # Naming an access action explicitly shows it without the toggle.
    assert set(await _actions(root, "action=audit.export")) == {"audit.export"}


async def test_items_carry_current_tenant_and_site_names(
    root: AsyncClient, factory: Factory
) -> None:
    tenant = await factory.tenant("Acme")
    site = await factory.site(tenant, "Taipei DC")
    gone = uuid.uuid4()
    await _seed(
        factory,
        _entry("n.1", tenant_id=tenant.id, site_id=site.id),
        _entry("n.2", tenant_id=gone),
    )
    items = {i["action"]: i for i in (await root.get("/api/audit-logs")).json()["items"]}
    assert (items["n.1"]["tenant_name"], items["n.1"]["site_name"]) == ("Acme", "Taipei DC")
    assert (items["n.2"]["tenant_name"], items["n.2"]["site_name"]) == (None, None)


async def test_scopes(make_client: ClientFactory, factory: Factory, root: AsyncClient) -> None:
    a, b = await factory.tenant("A"), await factory.tenant("B")
    site_a = await factory.site(a, "A-DC")
    await factory.site(b, "B-DC")

    everything = (await root.get("/api/audit-logs/scopes")).json()
    assert everything["platform"] is True
    assert [t["name"] for t in everything["tenants"]] == ["A", "B"]

    await factory.user("aud-a", tenant=a, roles=[(Role.AUDITOR, None)])
    auditor = make_client()
    await login(auditor, "aud-a")
    scoped = (await auditor.get("/api/audit-logs/scopes")).json()
    assert scoped == {
        "platform": False,
        "tenants": [{"id": str(a.id), "name": "A"}],
        "sites": [{"id": str(site_a.id), "tenant_id": str(a.id), "name": "A-DC"}],
    }

    await factory.user("ro", tenant=a, roles=[(Role.READONLY, None)])
    readonly = make_client()
    await login(readonly, "ro")
    assert (await readonly.get("/api/audit-logs/scopes")).status_code == 403


async def test_site_admin_sees_only_their_sites(
    make_client: ClientFactory, factory: Factory
) -> None:
    """M4 W2-c: a Site administrator reads the audit log of their Sites only; records without
    a Site and other tenants' records stay hidden. Export uses the same filter."""
    a, b = await factory.tenant("A"), await factory.tenant("B")
    dc1, dc2 = await factory.site(a, "DC1"), await factory.site(a, "DC2")
    b_dc = await factory.site(b, "B-DC")
    await _seed(
        factory,
        _entry("push.complete", tenant_id=a.id, site_id=dc1.id, object_id="mine"),
        _entry("push.complete", tenant_id=a.id, site_id=dc2.id, object_id="other-site"),
        _entry("user.create", tenant_id=a.id, object_id="tenant-level"),
        _entry("push.complete", tenant_id=b.id, site_id=b_dc.id, object_id="other-tenant"),
    )
    await factory.user("dc1-admin", tenant=a, roles=[(Role.SITE_ADMIN, dc1)])
    client = make_client()
    await login(client, "dc1-admin")

    response = await client.get("/api/audit-logs")
    assert response.status_code == 200, response.text
    assert [i["object_id"] for i in response.json()["items"]] == ["mine"]
    # Asking for another Site or tenant finds nothing.
    for query in (f"site_id={dc2.id}", f"tenant_id={b.id}"):
        assert (await client.get(f"/api/audit-logs?{query}")).json()["items"] == []
    assert (await client.get("/api/audit-logs/scopes")).json() == {
        "platform": False,
        "tenants": [{"id": str(a.id), "name": "A"}],
        "sites": [{"id": str(dc1.id), "tenant_id": str(a.id), "name": "DC1"}],
    }
    export = await client.get("/api/audit-logs/export.csv?columns=action,object_id")
    assert export.status_code == 200, export.text
    assert export.text.lstrip("﻿").splitlines() == ["action,object_id", "push.complete,mine"]

    # A tenant administrator still sees every record of the tenant.
    await factory.user("a-admin", tenant=a, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "a-admin")
    ids = {i["object_id"] for i in (await admin.get("/api/audit-logs")).json()["items"]}
    assert {"mine", "other-site", "tenant-level"} <= ids
    assert "other-tenant" not in ids


async def test_items_carry_the_hash_chain(root: AsyncClient) -> None:
    await root.post("/api/tenants", json={"name": "Acme"})
    items = (await root.get("/api/audit-logs?action=tenant.create")).json()["items"]
    newer = (await root.get("/api/audit-logs")).json()["items"]
    (item,) = items
    assert len(item["hash"]) == 64
    assert len(item["prev_hash"]) == 64
    # Each record's prev_hash is the hash of the record before it.
    by_id = {i["id"]: i for i in newer}
    assert by_id[item["id"]]["hash"] == item["hash"]
    successor = by_id.get(item["id"] + 1)
    if successor is not None:
        assert successor["prev_hash"] == item["hash"]
