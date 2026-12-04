"""Certificate import, versions, current version and metadata API (M2 WP-3)."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit.log import verify_chain
from app.certs.isolation import ParseResourceLimit
from app.certs.parse import fingerprint, private_key_pkcs8_der
from app.core.config import Settings
from app.models import AuditResult, Certificate, CertVersion, Role, Site, Tenant
from app.vault import Vault
from app.vault.cert_keys import CertKeyRef, KeyUse, open_cert_key
from tests import cert_fixtures as f
from tests.cert_api_helpers import (
    bundle,
    create,
    created_id,
    files,
    hierarchy,
    key_upload_on,
    renewal,
)
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@dataclass
class World:
    tenant: Tenant
    other: Tenant
    site1: Site
    site2: Site
    admin: AsyncClient


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    tenant, other = await factory.tenant("Tenant A"), await factory.tenant("Tenant B")
    site1, site2 = await factory.site(tenant, "A-1"), await factory.site(tenant, "A-2")
    await factory.user("admin-a", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "admin-a")
    return World(tenant, other, site1, site2, admin)


async def _versions(sm: async_sessionmaker[AsyncSession], cert_id: str) -> list[CertVersion]:
    async with sm() as db:
        rows = await db.scalars(
            select(CertVersion)
            .where(CertVersion.certificate_id == uuid.UUID(cert_id))
            .order_by(CertVersion.version_no)
        )
        return list(rows)


def _codes(body: dict[str, object]) -> set[str]:
    findings = body["findings"]
    assert isinstance(findings, list)
    return {x["code"] for x in findings}


# --- new certificate -------------------------------------------------------------------


async def test_import_stores_the_assessed_chain_and_sealed_key(
    world: World, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession], vault: Vault
) -> None:
    h, upload = bundle()
    response = await create(world.admin, "www", [world.site1.id], upload=upload, tags=["web"])
    assert response.status_code == 201, response.text
    body = response.json()
    cert, version = body["certificate"], body["version"]
    assert cert["tenant_id"] == str(world.tenant.id)
    assert cert["site_ids"] == [str(world.site1.id)]
    assert cert["tags"] == ["web"]
    assert cert["current_version"]["id"] == version["id"]
    assert version["version_no"] == 1
    assert version["is_current"] is True
    assert version["chain_length"] == 1
    assert version["key_reused"] is False
    assert version["source"] == "upload"
    assert version["fingerprint_sha256"] == fingerprint(h.leaf)
    assert version["san"] == [{"type": "dns", "value": "www.example.com"}]
    # Leaf and intermediate without the root: stored with the warning (M2-Q25).
    assert _codes(body) == {"missing_intermediate"}

    (stored,) = await _versions(sessionmaker, cert["id"])
    assert stored.leaf_der == f.der(h.leaf)
    assert stored.chain_der == [f.der(h.inter)]
    ref = CertKeyRef(stored.tenant_id, stored.id)
    plain = open_cert_key(vault, ref, stored.private_key_enc, KeyUse.DOWNLOAD)
    assert plain == private_key_pkcs8_der(h.leaf_key)
    assert plain not in stored.private_key_enc

    (record,) = await factory.audit("certificate.create")
    assert record.result is AuditResult.SUCCESS
    assert record.tenant_id == world.tenant.id
    assert record.site_id == world.site1.id
    assert record.object_id == cert["id"]
    assert record.details == {
        "name": "www",
        "formats": ["key", "pem"],
        "findings": ["missing_intermediate"],
        "version_no": 1,
        "fingerprint": stored.fingerprint_sha256,
        "reused_from_version": None,
        "site_ids": [str(world.site1.id)],
    }


async def test_full_chain_with_root_and_pfx(world: World) -> None:
    h = hierarchy()
    upload = files(f.pfx(h.leaf_key, h.leaf, [h.inter, h.root]))
    response = await create(world.admin, "pfx", upload=upload, password=f.PASSWORD)
    assert response.status_code == 201, response.text
    assert _codes(response.json()) == {"root_not_stored"}
    assert response.json()["version"]["chain_length"] == 1


async def test_rejected_import_stores_nothing(
    world: World, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    h = hierarchy()
    upload = files(f.pem(h.leaf, h.inter), f.key_bytes(f.ec_key()))
    response = await create(world.admin, "mismatch", upload=upload)
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == "certificate_rejected"
    assert "private_key_mismatch" in _codes(detail)
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(Certificate)) == 0
    (record,) = await factory.audit("certificate.create")
    assert record.result is AuditResult.FAILURE
    assert record.reason == "certificate_rejected"
    assert "private_key_mismatch" in record.details["findings"]


async def test_expired_leaf_is_rejected(world: World) -> None:
    now = datetime.now(UTC)
    h = hierarchy(not_before=now - timedelta(days=60), not_after=now - timedelta(days=1))
    response = await create(world.admin, "old", upload=bundle(h)[1])
    assert response.status_code == 422
    assert "expired" in _codes(response.json()["detail"])


async def test_new_certificate_needs_its_private_key(world: World) -> None:
    h = hierarchy()
    response = await create(world.admin, "nokey", upload=files(f.pem(h.leaf, h.inter)))
    assert response.status_code == 422
    assert "private_key_missing" in _codes(response.json()["detail"])


async def test_password_never_reaches_response_or_audit(world: World, factory: Factory) -> None:
    h = hierarchy()
    upload = files(f.pfx(h.leaf_key, h.leaf, [h.inter]))
    wrong = "wrong-" + f.PASSWORD
    response = await create(world.admin, "pfx", upload=upload, password=wrong)
    assert response.status_code == 422
    assert "wrong_password" in _codes(response.json()["detail"])
    assert wrong not in response.text
    (record,) = await factory.audit("certificate.create")
    assert wrong not in str(record.details)
    missing = await create(world.admin, "pfx", upload=upload)
    assert "password_required" in _codes(missing.json()["detail"])


async def test_name_must_be_unique_in_tenant(world: World) -> None:
    await created_id(world.admin, "dup")
    response = await create(world.admin, "dup")
    assert response.status_code == 409
    assert response.json()["detail"] == "certificate_name_taken"


async def test_unknown_or_foreign_site(world: World, factory: Factory) -> None:
    site_b = await factory.site(world.other, "B-1")
    for site_id in (site_b.id, uuid.uuid4()):
        response = await create(world.admin, "x", [site_id])
        assert response.status_code == 422
        assert response.json()["detail"] == "unknown_site"


async def test_system_admin_must_name_the_tenant(
    world: World, make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    root = make_client()
    await login(root, "root")
    response = await create(root, "x")
    assert response.status_code == 422
    assert response.json()["detail"] == "tenant_required"
    assert (await create(root, "x", tenant_id=uuid.uuid4())).status_code == 404
    response = await create(root, "x", tenant_id=world.tenant.id)
    assert response.status_code == 201
    assert response.json()["certificate"]["tenant_id"] == str(world.tenant.id)


async def test_invalid_base64_and_oversized_request(world: World) -> None:
    response = await world.admin.post(
        "/api/certificates", json={"name": "x", "files": [{"data": "%%%not-base64%%%"}]}
    )
    assert response.status_code == 422
    assert "not-base64" not in response.text
    response = await world.admin.post(
        "/api/certificates",
        content=b"{}",
        headers={"content-type": "application/json", "content-length": str(3 * 1024 * 1024)},
    )
    assert response.status_code == 413


async def test_parse_resource_limit_is_a_rejection(
    world: World, app: FastAPI, monkeypatch: pytest.MonkeyPatch, factory: Factory
) -> None:
    async def exhausted(_: object) -> object:
        raise ParseResourceLimit

    monkeypatch.setattr(app.state.resources.cert_parser, "evaluate", exhausted)
    response = await create(world.admin, "big")
    assert response.status_code == 422
    assert _codes(response.json()["detail"]) == {"parse_resource_limit"}
    (record,) = await factory.audit("certificate.create")
    assert record.reason == "certificate_rejected"


async def test_import_options(world: World, make_client: ClientFactory, factory: Factory) -> None:
    response = await world.admin.get("/api/certificates/import-options")
    assert response.status_code == 200
    assert response.json()["private_key_upload_enabled"] is True
    assert response.json()["max_bytes"] == 1_048_576
    await factory.user("ro", tenant=world.tenant, roles=[(Role.READONLY, None)])
    ro = make_client()
    await login(ro, "ro")
    assert (await ro.get("/api/certificates/import-options")).status_code == 403


# --- private key upload switch (M2-Q13) --------------------------------------------------


async def test_key_upload_switch_off(
    world: World, app: FastAPI, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    h, upload = bundle()
    cert_id = (await create(world.admin, "www", upload=upload)).json()["certificate"]["id"]
    app.state.resources.settings.cert_key_upload_enabled = False

    assert (await world.admin.get("/api/certificates/import-options")).json()[
        "private_key_upload_enabled"
    ] is False
    response = await create(world.admin, "new", upload=upload)
    assert response.status_code == 403
    assert response.json()["detail"] == "private_key_upload_disabled"

    renewed = renewal(h)
    with_key = files(f.pem(renewed.leaf, renewed.inter), f.key_bytes(renewed.leaf_key))
    response = await world.admin.post(
        f"/api/certificates/{cert_id}/versions", json={"files": with_key}
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "private_key_upload_disabled"
    # Reusing the stored key needs no upload.
    response = await world.admin.post(
        f"/api/certificates/{cert_id}/versions",
        json={"files": files(f.pem(renewed.leaf, renewed.inter))},
    )
    assert response.status_code == 201, response.text
    assert response.json()["version"]["key_reused"] is True
    failures = [r for r in await factory.audit() if r.result is AuditResult.FAILURE]
    assert [r.reason for r in failures] == ["private_key_upload_disabled"] * 2


# --- new versions ----------------------------------------------------------------------


async def test_new_version_reuses_the_key(
    world: World, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession], vault: Vault
) -> None:
    h, upload = bundle()
    cert_id = (
        await create(world.admin, "www", [world.site1.id, world.site2.id], upload=upload)
    ).json()["certificate"]["id"]
    renewed = renewal(h)
    response = await world.admin.post(
        f"/api/certificates/{cert_id}/versions",
        json={"files": files(f.pem(renewed.leaf, renewed.inter))},
    )
    assert response.status_code == 201, response.text
    version = response.json()["version"]
    assert version["version_no"] == 2
    assert version["key_reused"] is True
    # A new version does not become current by itself (M2-Q11).
    assert version["is_current"] is False
    assert response.json()["certificate"]["current_version"]["version_no"] == 1

    first, second = await _versions(sessionmaker, cert_id)
    assert second.private_key_enc != first.private_key_enc
    plain = open_cert_key(
        vault, CertKeyRef(second.tenant_id, second.id), second.private_key_enc, KeyUse.PUSH
    )
    assert plain == private_key_pkcs8_der(h.leaf_key)

    records = await factory.audit("certificate.version_create")
    assert sorted(str(r.site_id) for r in records) == sorted(
        [str(world.site1.id), str(world.site2.id)]
    )
    assert {r.details["reused_from_version"] for r in records} == {1}
    assert len({r.trace_id for r in records}) == 1


async def test_new_key_must_be_uploaded(world: World) -> None:
    h, upload = bundle()
    cert_id = (await create(world.admin, "www", upload=upload)).json()["certificate"]["id"]
    renewed = renewal(h, same_key=False)
    url = f"/api/certificates/{cert_id}/versions"
    response = await world.admin.post(url, json={"files": files(f.pem(renewed.leaf))})
    assert response.status_code == 422
    assert "private_key_missing" in _codes(response.json()["detail"])
    upload = files(f.pem(renewed.leaf, renewed.inter), f.key_bytes(renewed.leaf_key))
    response = await world.admin.post(url, json={"files": upload})
    assert response.status_code == 201
    assert response.json()["version"]["key_reused"] is False


async def test_duplicate_version_is_refused(world: World) -> None:
    _, upload = bundle()
    cert_id = (await create(world.admin, "www", upload=upload)).json()["certificate"]["id"]
    response = await world.admin.post(
        f"/api/certificates/{cert_id}/versions", json={"files": upload}
    )
    assert response.status_code == 409
    assert response.json()["detail"] == "duplicate_version"


# --- current version and metadata ------------------------------------------------------


async def test_switch_current_version(world: World, factory: Factory) -> None:
    h, upload = bundle()
    cert_id = (await create(world.admin, "www", upload=upload)).json()["certificate"]["id"]
    renewed = renewal(h)
    v2 = (
        await world.admin.post(
            f"/api/certificates/{cert_id}/versions",
            json={"files": files(f.pem(renewed.leaf, renewed.inter))},
        )
    ).json()["version"]
    url = f"/api/certificates/{cert_id}/current-version"
    response = await world.admin.put(url, json={"version_id": v2["id"]})
    assert response.status_code == 200
    assert response.json()["current_version"]["version_no"] == 2
    (record,) = await factory.audit("certificate.current_version_set")
    assert record.details == {"from_version": 1, "to_version": 2, "site_ids": []}
    assert record.site_id is None

    other_id = await created_id(world.admin, "other")
    other = (await world.admin.get(f"/api/certificates/{other_id}")).json()
    response = await world.admin.put(url, json={"version_id": other["current_version"]["id"]})
    assert response.status_code == 404

    versions = (await world.admin.get(f"/api/certificates/{cert_id}/versions")).json()
    assert [(v["version_no"], v["is_current"]) for v in versions] == [(2, True), (1, False)]


async def test_update_metadata_and_sites(world: World, factory: Factory) -> None:
    cert_id = await created_id(world.admin, "www", [world.site1.id])
    await created_id(world.admin, "taken")
    url = f"/api/certificates/{cert_id}"
    assert (await world.admin.patch(url, json={"name": "taken"})).status_code == 409
    response = await world.admin.patch(
        url,
        json={
            "name": "renamed",
            "tags": ["a", "a", "b"],
            "site_ids": [str(world.site2.id)],
            "expiry_notify_days": 14,
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["name"], body["tags"], body["expiry_notify_days"]) == ("renamed", ["a", "b"], 14)
    assert body["site_ids"] == [str(world.site2.id)]
    records = [
        r for r in await factory.audit("certificate.update") if r.result is AuditResult.SUCCESS
    ]
    # Sites before and after the change each get a record (Q-33 B).
    assert sorted(str(r.site_id) for r in records) == sorted(
        [str(world.site1.id), str(world.site2.id)]
    )
    assert set(records[0].details["changes"]) == {
        "name",
        "tags",
        "site_ids",
        "expiry_notify_days",
    }


async def test_list_filters(world: World) -> None:
    await created_id(world.admin, "alpha", [world.site1.id])
    await created_id(world.admin, "beta", [world.site2.id])
    await created_id(world.admin, "shared")
    response = await world.admin.get("/api/certificates")
    assert response.json()["total"] == 3
    names = [c["name"] for c in response.json()["items"]]
    assert names == ["alpha", "beta", "shared"]

    async def names_for(**params: str) -> list[str]:
        page = (await world.admin.get("/api/certificates", params=params)).json()
        return [c["name"] for c in page["items"]]

    assert await names_for(site_id=str(world.site1.id)) == ["alpha"]
    assert await names_for(q="ET") == ["beta"]
    assert await names_for(q="%") == []
    soon = (datetime.now(UTC) + timedelta(days=200)).isoformat()
    assert await names_for(expires_before=soon) == ["alpha", "beta", "shared"]
    assert await names_for(expires_before=datetime.now(UTC).isoformat()) == []
    assert await names_for(limit="1", offset="1") == ["beta"]


async def test_audit_chain_stays_valid(
    world: World, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await created_id(world.admin, "multi", [world.site1.id, world.site2.id])
    await created_id(world.admin, "shared")
    async with sessionmaker() as db:
        report = await verify_chain(db)
    assert report.ok
