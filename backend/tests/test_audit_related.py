"""Push target and certificate names beside audit records (WP-7 follow-up, 2026-12-09)."""

import csv
import io
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.audit.access import CSV_COLUMNS
from app.audit.log import AuditEntry, append
from app.models import AuditResult, Certificate, Role, Tenant
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _certificate(factory: Factory, tenant: Tenant, name: str) -> uuid.UUID:
    async with factory.sessionmaker() as db:
        cert = Certificate(tenant_id=tenant.id, name=name)
        db.add(cert)
        await db.commit()
        return cert.id


async def _seed(factory: Factory, *entries: AuditEntry) -> None:
    async with factory.sessionmaker() as db:
        for entry in entries:
            await append(db, entry)
        await db.commit()


def _entry(action: str, tenant: Tenant | None, **kw: object) -> AuditEntry:
    return AuditEntry(
        action=action,
        result=AuditResult.SUCCESS,
        tenant_id=None if tenant is None else tenant.id,
        **kw,  # type: ignore[arg-type]
    )


async def _seed_records(factory: Factory) -> None:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    www = await _certificate(factory, acme, "www.acme.test")
    other = await _certificate(factory, beta, "beta-secret-name")
    await _seed(
        factory,
        # Push record: target in details, certificate by id.
        _entry(
            "r.push",
            acme,
            object_type="push_job",
            details={"target": "PVE249", "certificate_id": str(www)},
        ),
        # Binding created: the record names the certificate itself.
        _entry(
            "r.binding",
            acme,
            object_type="binding",
            details={"target": "PVE249", "certificate": "as-named", "certificate_id": str(www)},
        ),
        # A record about a target names it "name".
        _entry("r.target", acme, object_type="target", details={"name": "FG100F"}),
        # A record about a certificate: its own object id.
        _entry("r.cert", acme, object_type="certificate", object_id=str(www)),
        # Another tenant's certificate id is never resolved.
        _entry("r.cross", acme, details={"target": "PVE249", "certificate_id": str(other)}),
        # Unknown or malformed ids, platform records: nothing.
        _entry("r.unknown", acme, details={"certificate_id": str(uuid.uuid4())}),
        _entry("r.bad", acme, details={"certificate_id": "not-a-uuid", "target": 5}),
        _entry("r.platform", None, details={"certificate_id": str(www)}),
    )


EXPECTED = {
    "r.push": ("PVE249", "www.acme.test"),
    "r.binding": ("PVE249", "as-named"),
    "r.target": ("FG100F", None),
    "r.cert": (None, "www.acme.test"),
    "r.cross": ("PVE249", None),
    "r.unknown": (None, None),
    "r.bad": (None, None),
    "r.platform": (None, None),
}


async def test_list_items_carry_target_and_certificate_names(
    root: AsyncClient, factory: Factory
) -> None:
    await _seed_records(factory)
    response = await root.get("/api/audit-logs?action_prefix=r.")
    assert response.status_code == 200, response.text
    got = {i["action"]: (i["target_name"], i["certificate_name"]) for i in response.json()["items"]}
    assert got == EXPECTED


async def test_csv_has_the_two_columns(root: AsyncClient, factory: Factory) -> None:
    await _seed_records(factory)
    response = await root.get("/api/audit-logs/export.csv?action_prefix=r.")
    assert response.status_code == 200, response.text
    reader = csv.DictReader(io.StringIO(response.text[1:]))
    assert tuple(reader.fieldnames or ()) == CSV_COLUMNS
    assert len(CSV_COLUMNS) == 20
    got = {r["action"]: (r["target_name"] or None, r["certificate_name"] or None) for r in reader}
    assert got == EXPECTED
    assert "beta-secret-name" not in response.text


async def test_csv_column_subset(root: AsyncClient, factory: Factory) -> None:
    await _seed_records(factory)
    response = await root.get(
        "/api/audit-logs/export.csv?action=r.push&columns=action,target_name,certificate_name"
    )
    assert response.status_code == 200, response.text
    assert response.text[1:].splitlines() == [
        "action,target_name,certificate_name",
        "r.push,PVE249,www.acme.test",
    ]


async def test_tenant_readers_see_only_their_records(
    make_client: ClientFactory, factory: Factory
) -> None:
    await _seed_records(factory)
    acme, beta = await _tenant(factory, "Acme"), await _tenant(factory, "Beta")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])

    acme_client = make_client()
    await login(acme_client, "acme-admin")
    response = await acme_client.get("/api/audit-logs?action_prefix=r.")
    assert response.status_code == 200, response.text
    got = {i["action"]: (i["target_name"], i["certificate_name"]) for i in response.json()["items"]}
    assert got == {k: v for k, v in EXPECTED.items() if k != "r.platform"}
    assert "beta-secret-name" not in response.text

    beta_client = make_client()
    await login(beta_client, "beta-admin")
    response = await beta_client.get("/api/audit-logs?action_prefix=r.")
    assert response.status_code == 200, response.text
    assert response.json()["items"] == []


async def _tenant(factory: Factory, name: str) -> Tenant:
    async with factory.sessionmaker() as db:
        tenant = await db.scalar(select(Tenant).where(Tenant.name == name))
    assert tenant is not None
    return tenant
