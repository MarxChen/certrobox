"""Replacement policy API (M3 WP-5): levels (M3-Q07), policy.manage (M3-Q22), validation,
audit with before / after values, tenant isolation, and the worker applying the policies.

Inspections are file inspections run in-process; nothing connects anywhere.
"""

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient

from app.certs.parse import fingerprint
from app.core.config import Settings
from app.models import AuditResult, Role, Site, Tenant
from tests import cert_fixtures as f
from tests.cert_api_helpers import files, hierarchy, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

URL = "/api/replacement-policies"


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@dataclass
class World:
    acme: Tenant
    beta: Tenant
    site1: Site


@pytest.fixture
async def world(factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1)


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def body(name: str, new: list[bytes], **extra: Any) -> dict[str, Any]:
    return {"name": name, "new_intermediates": [b64(d) for d in new], **extra}


async def test_levels_and_permissions(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    h = hierarchy()
    root = await as_user(make_client, "root")
    response = await root.post(
        URL,
        json=body(
            "TWCA 2026",
            [f.pem(h.inter)],
            old_intermediates=[b64(f.der(h.root))],
            expected_chain=[b64(f.pem(h.inter)), b64(f.der(h.root))],
            issued_after="2026-01-01T00:00:00Z",
        ),
    )
    assert response.status_code == 201, response.text
    platform = response.json()
    assert platform["tenant_id"] is None
    assert platform["enabled"] is True
    assert [c["sha256"] for c in platform["expected_chain"]] == [
        fingerprint(h.inter),
        fingerprint(h.root),
    ]
    assert platform["new_intermediates"][0]["subject"].endswith("CN=Test Issuing CA")

    acme = await as_user(make_client, "acme-admin")
    response = await acme.post(URL, json=body("acme change", [f.pem(h.inter)]))
    assert response.status_code == 201, response.text
    own = response.json()
    assert own["tenant_id"] == str(world.acme.id)
    beta = await as_user(make_client, "beta-admin")
    beta_policy = (await beta.post(URL, json=body("beta change", [f.pem(h.inter)]))).json()

    # A tenant administrator cannot change platform policies nor touch another tenant's.
    assert (await acme.patch(f"{URL}/{platform['id']}", json={"enabled": False})).status_code == 403
    assert (await acme.delete(f"{URL}/{platform['id']}")).status_code == 403
    assert (await acme.get(f"{URL}/{beta_policy['id']}")).status_code == 404
    assert (
        await acme.patch(f"{URL}/{beta_policy['id']}", json={"enabled": False})
    ).status_code == 404
    response = await acme.post(URL, json=body("x", [f.pem(h.inter)], tenant_id=str(world.beta.id)))
    assert response.status_code == 404

    # Reading: platform policies and the own tenant's, with inspect.read.
    for name in ("acme-ro", "site1-admin"):
        client = await as_user(make_client, name)
        ids = {p["id"] for p in (await client.get(URL)).json()}
        assert ids == {platform["id"], own["id"]}
        assert (await client.post(URL, json=body("y", [f.pem(h.inter)]))).status_code == 403
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get(URL)).status_code == 403
    all_ids = {p["id"] for p in (await root.get(URL)).json()}
    assert all_ids == {platform["id"], own["id"], beta_policy["id"]}

    [created] = [
        a for a in await factory.audit("replacement_policy.create") if a.object_id == platform["id"]
    ]
    assert created.result == AuditResult.SUCCESS
    assert created.details["new_intermediates"] == [fingerprint(h.inter)]
    assert created.details["old_intermediates"] == [fingerprint(h.root)]
    assert created.details["issued_after"] == "2026-01-01T00:00:00+00:00"


async def test_validation_and_conflicts(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    h = hierarchy()
    acme = await as_user(make_client, "acme-admin")
    response = await acme.post(URL, json=body("leaf", [f.pem(h.inter), f.pem(h.leaf)]))
    assert response.status_code == 422
    assert response.json()["detail"] == {
        "code": "policy_certificate_not_ca",
        "field": "new_intermediates",
        "index": 1,
    }
    response = await acme.post(URL, json=body("key", [f.pem(h.inter) + f.key_bytes(h.inter_key)]))
    assert response.json()["detail"]["code"] == "policy_private_key_not_allowed"
    response = await acme.post(
        URL, json=body("junk", [f.pem(h.inter)], expected_chain=[b64(b"junk")])
    )
    assert response.json()["detail"] == {
        "code": "policy_certificate_invalid",
        "field": "expected_chain",
        "index": 0,
    }
    response = await acme.post(URL, json=body("two", [f.pem(h.inter, h.root)]))
    assert response.json()["detail"]["code"] == "policy_certificate_invalid"
    assert (await acme.post(URL, json={"name": "none", "new_intermediates": []})).status_code == 422

    assert (await acme.post(URL, json=body("same", [f.pem(h.inter)]))).status_code == 201
    response = await acme.post(URL, json=body("same", [f.pem(h.inter)]))
    assert (response.status_code, response.json()["detail"]) == (409, "policy_name_taken")
    # The same name at the platform level is another level.
    root = await as_user(make_client, "root")
    assert (await root.post(URL, json=body("same", [f.pem(h.inter)]))).status_code == 201

    failures = [
        a
        for a in await factory.audit("replacement_policy.create")
        if a.result == AuditResult.FAILURE
    ]
    assert [a.reason for a in failures] == [
        "policy_certificate_not_ca",
        "policy_private_key_not_allowed",
        "policy_certificate_invalid",
        "policy_certificate_invalid",
        "policy_name_taken",
    ]
    assert "PRIVATE" not in str([a.details for a in failures])


async def test_update_records_changes_and_delete(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    h, other = hierarchy(), hierarchy()
    acme = await as_user(make_client, "acme-admin")
    policy = (
        await acme.post(
            URL,
            json=body(
                "change",
                [f.pem(h.inter)],
                expected_chain=[b64(f.pem(h.inter))],
                issued_after="2026-01-01T00:00:00Z",
            ),
        )
    ).json()
    response = await acme.patch(
        f"{URL}/{policy['id']}",
        json={
            "name": "renamed",
            "new_intermediates": [b64(f.pem(other.inter))],
            "expected_chain": [],
            "clear_issued_after": True,
            "enabled": False,
        },
    )
    assert response.status_code == 200, response.text
    updated = response.json()
    assert (updated["name"], updated["enabled"]) == ("renamed", False)
    assert (updated["expected_chain"], updated["issued_after"]) == (None, None)
    [audit] = await factory.audit("replacement_policy.update")
    assert audit.details["changes"] == {
        "name": {"old": "change", "new": "renamed"},
        "enabled": {"old": True, "new": False},
        "new_intermediates": {"old": [fingerprint(h.inter)], "new": [fingerprint(other.inter)]},
        "expected_chain": {"old": [fingerprint(h.inter)], "new": None},
        "issued_after": {"old": "2026-01-01T00:00:00+00:00", "new": None},
    }
    assert (await acme.delete(f"{URL}/{policy['id']}")).status_code == 204
    assert (await acme.get(f"{URL}/{policy['id']}")).status_code == 404
    [deleted] = await factory.audit("replacement_policy.delete")
    assert (deleted.result, deleted.details["name"]) == (AuditResult.SUCCESS, "renamed")


async def test_worker_applies_the_owners_policies(make_client: ClientFactory, world: World) -> None:
    h = hierarchy()
    upload = files(f.pem(h.leaf, h.inter))
    root = await as_user(make_client, "root")
    acme = await as_user(make_client, "acme-admin")
    beta = await as_user(make_client, "beta-admin")
    tomorrow = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    await root.post(URL, json=body("platform", [f.pem(h.inter)]))
    await acme.post(URL, json=body("acme", [f.pem(h.inter)], issued_after=tomorrow))
    await acme.post(URL, json=body("acme off", [f.pem(h.inter)], enabled=False))
    await beta.post(URL, json=body("beta", [f.pem(h.inter)]))
    unrelated = hierarchy()
    await acme.post(URL, json=body("unrelated", [f.pem(unrelated.inter)]))

    def policies(client_report: dict[str, Any]) -> dict[str, list[str]]:
        [address] = client_report["report"]["addresses"]
        return {p["name"]: p["reasons"] for p in address["policies"]}

    [item] = (await acme.post("/api/inspections/file", json={"files": upload})).json()["items"]
    detail = (await acme.get(f"/api/inspections/{item['id']}")).json()
    found = policies(detail)
    assert set(found) == {"platform", "acme"}
    assert "policy_issued_too_early" in found["acme"]
    assert "policy_old_intermediate" not in found["platform"]

    # A platform-level inspection gets the platform policies only.
    [item] = (await root.post("/api/inspections/file", json={"files": upload})).json()["items"]
    detail = (await root.get(f"/api/inspections/{item['id']}")).json()
    assert set(policies(detail)) == {"platform"}
