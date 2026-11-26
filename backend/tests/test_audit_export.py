"""Audit log CSV export: content, spreadsheet safety, row limit, snapshot, and its own audit."""

import csv
import io

import pytest
from httpx import AsyncClient

from app.audit.access import CSV_COLUMNS
from app.audit.log import AuditEntry, append
from app.core.config import Settings
from app.models import AuditResult, Role
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


def _parse(body: str) -> list[dict[str, str]]:
    assert body.startswith("﻿")
    reader = csv.DictReader(io.StringIO(body[1:]))
    assert tuple(reader.fieldnames or ()) == CSV_COLUMNS
    return list(reader)


async def test_export_content_and_headers(root: AsyncClient, factory: Factory) -> None:
    tenant = (await root.post("/api/tenants", json={"name": "Acme"})).json()
    await root.post("/api/tenants", json={"name": "Acme"})  # failure

    response = await root.get("/api/audit-logs/export.csv?action=tenant.create")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/csv; charset=utf-8"
    assert response.headers["content-disposition"].startswith('attachment; filename="crx-audit-')
    assert response.headers["cache-control"] == "no-store"
    rows = _parse(response.text)
    assert [(r["result"], r["reason"]) for r in rows] == [
        ("success", ""),
        ("failure", "tenant_name_taken"),
    ]
    assert rows[0]["tenant_id"] == tenant["id"]
    assert rows[0]["tenant_name"] == "Acme"
    assert rows[0]["actor_label"] == "root"
    assert rows[0]["ts"].endswith("+00:00")
    assert int(rows[0]["id"]) < int(rows[1]["id"])  # oldest first
    assert len(rows[0]["hash"]) == 64

    (export,) = await factory.audit("audit.export")
    assert export.result is AuditResult.SUCCESS
    assert export.details == {
        "filters": {"action": "tenant.create"},
        "columns": list(CSV_COLUMNS),
        "row_count": 2,
    }


async def test_selected_columns_in_requested_order(root: AsyncClient, factory: Factory) -> None:
    await root.post("/api/tenants", json={"name": "Acme"})
    response = await root.get(
        "/api/audit-logs/export.csv",
        params={"action": "tenant.create", "columns": "hash,action,ts,actor_label"},
    )
    assert response.status_code == 200
    body = response.text
    assert body.startswith("﻿")
    reader = csv.reader(io.StringIO(body[1:]))
    header, row = next(reader), next(reader)
    assert header == ["hash", "action", "ts", "actor_label"]
    assert row[1] == "tenant.create"
    assert row[3] == "root"
    assert len(row[0]) == 64
    (export,) = await factory.audit("audit.export")
    assert export.details["columns"] == ["hash", "action", "ts", "actor_label"]


@pytest.mark.parametrize("columns", ["", "action,bogus", "action,action", "password_hash"])
async def test_invalid_columns_refused_and_audited(
    root: AsyncClient, factory: Factory, columns: str
) -> None:
    response = await root.get("/api/audit-logs/export.csv", params={"columns": columns})
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid_columns"
    (export,) = await factory.audit("audit.export")
    assert export.result is AuditResult.FAILURE
    assert export.reason == "invalid_columns"
    assert export.details["columns"] == columns


async def test_formula_cells_are_neutralised(root: AsyncClient, factory: Factory) -> None:
    async with factory.sessionmaker() as db:
        for label in ("=1+1", "+SUM(A1)", "-2", "@cmd", "\tx", "safe"):
            await append(
                db,
                AuditEntry(
                    action="x.formula",
                    result=AuditResult.SUCCESS,
                    actor_label=label,
                    details={"note": "=HYPERLINK()"},
                ),
            )
        await db.commit()
    rows = _parse((await root.get("/api/audit-logs/export.csv?action=x.formula")).text)
    assert [r["actor_label"] for r in rows] == [
        "'=1+1",
        "'+SUM(A1)",
        "'-2",
        "'@cmd",
        "'\tx",
        "safe",
    ]
    # details is JSON text starting with "{", never a formula.
    assert rows[0]["details"] == '{"note": "=HYPERLINK()"}'


async def test_too_large_is_refused_and_audited(
    root: AsyncClient, factory: Factory, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "audit_export_max_rows", 2)
    for name in ("A", "B", "C"):
        await root.post("/api/tenants", json={"name": name})
    response = await root.get("/api/audit-logs/export.csv?action=tenant.create")
    assert response.status_code == 422
    assert response.json() == {"detail": "export_too_large"}
    # Narrower filters fit (one login so far).
    narrowed = await root.get("/api/audit-logs/export.csv?action=auth.login")
    assert narrowed.status_code == 200

    refused, done = await factory.audit("audit.export")
    assert (refused.result, refused.reason) == (AuditResult.FAILURE, "export_too_large")
    assert refused.details == {
        "filters": {"action": "tenant.create"},
        "columns": list(CSV_COLUMNS),
        "row_count": 3,
        "max_rows": 2,
    }
    assert (done.result, done.details["row_count"]) == (AuditResult.SUCCESS, 1)


async def test_refused_without_audit_read(make_client: ClientFactory, factory: Factory) -> None:
    tenant = await factory.tenant("T")
    await factory.user("op", tenant=tenant, roles=[(Role.OPERATOR, None)])
    client = make_client()
    await login(client, "op")
    assert (await client.get("/api/audit-logs/export.csv")).status_code == 403
    (row,) = await factory.audit("audit.export")
    assert (row.result, row.reason, row.tenant_id) == (AuditResult.FAILURE, "forbidden", tenant.id)


async def test_export_excludes_rows_after_snapshot_and_its_own_record(
    root: AsyncClient, factory: Factory
) -> None:
    await root.post("/api/tenants", json={"name": "A"})
    rows = _parse((await root.get("/api/audit-logs/export.csv?include_access_logs=true")).text)
    assert "audit.export" not in {r["action"] for r in rows}
    (export,) = await factory.audit("audit.export")
    assert export.details["row_count"] == len(rows)
    assert max(int(r["id"]) for r in rows) < export.id


async def test_export_is_tenant_scoped(make_client: ClientFactory, factory: Factory) -> None:
    a, b = await factory.tenant("A"), await factory.tenant("B")
    await factory.user("admin-b", tenant=b, roles=[(Role.TENANT_ADMIN, None)])
    admin_b = make_client()
    await login(admin_b, "admin-b")
    await admin_b.post(f"/api/tenants/{b.id}/sites", json={"name": "secret B", "kind": "unit"})

    await factory.user("aud-a", tenant=a, roles=[(Role.AUDITOR, None)])
    auditor = make_client()
    await login(auditor, "aud-a")
    for query in ("", f"?tenant_id={b.id}", "?include_access_logs=true"):
        response = await auditor.get(f"/api/audit-logs/export.csv{query}")
        assert response.status_code == 200
        assert "secret B" not in response.text
        assert all(r["tenant_id"] == str(a.id) for r in _parse(response.text))
