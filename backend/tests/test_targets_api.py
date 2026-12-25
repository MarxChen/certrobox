"""Push targets and bindings API (M4 WP-2a): device definitions (W2-a), target.manage, Site
scope (404 outside, 403 without manage), the certificate scope of bindings (W2-b), write-only
credentials, audit, and tenant isolation.

Nothing connects to a device: WP-2a only stores targets. A test-only device definition stands in
for the first real Connector (WP-3).
"""

import json
import uuid
from dataclasses import dataclass, replace
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select, update

from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.models import AuditResult, Binding, CertVersion, Role, Site, Target, Tenant
from app.vault import Vault
from app.vault.target_credentials import TargetCredentialRef, open_target_credential
from tests.cert_api_helpers import created_id, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

TARGETS = "/api/targets"
# A canary, searched for in every response and audit record.
TOKEN = "crx-test-token-7f3a9c"


class FakeParams(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    vdom: str = Field(default="root", pattern=r"^[a-z0-9]{1,15}$")


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


FAKE = DeviceDefinition(
    kind="fakegate",
    default_port=8443,
    services=("management", "sslvpn"),
    credential=FakeCredential,
    params=FakeParams,
)


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture
def devices(app: FastAPI) -> DeviceRegistry:
    registry = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=registry)
    return registry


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
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("site2-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site2)])
    await factory.user("acme-op", tenant=acme, roles=[(Role.OPERATOR, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("site1-ro", tenant=acme, roles=[(Role.READONLY, site1)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1, site2, beta_site)


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


def target_body(site: Site, name: str = "fw1", **extra: Any) -> dict[str, Any]:
    return {"site_id": str(site.id), "name": name, "kind": "fakegate", "host": "10.16.0.5", **extra}


async def new_target(client: AsyncClient, site: Site, name: str = "fw1", **extra: Any) -> str:
    response = await client.post(TARGETS, json=target_body(site, name, **extra))
    assert response.status_code == 201, response.text
    target_id: str = response.json()["id"]
    return target_id


async def test_only_registered_kinds_are_accepted(make_client: ClientFactory, world: World) -> None:
    """The build's own registry (Proxmox VE from WP-5b, FortiGate from WP-6, FortiWeb from M5
    WP-2, FortiADC from M5 WP-4): other kinds are refused."""
    root = await as_user(make_client, "root")
    kinds = [k["kind"] for k in (await root.get("/api/device-kinds")).json()]
    assert kinds == ["fortiadc", "fortigate", "fortiweb", "proxmox"]
    response = await root.post(TARGETS, json=target_body(world.site1))
    assert response.status_code == 422
    assert response.json()["detail"] == "target_kind_unknown"


async def test_device_kinds(
    make_client: ClientFactory, world: World, devices: DeviceRegistry
) -> None:
    ro = await as_user(make_client, "acme-ro")
    [kind] = (await ro.get("/api/device-kinds")).json()
    assert (kind["kind"], kind["default_port"], kind["services"]) == (
        "fakegate",
        8443,
        ["management", "sslvpn"],
    )
    assert set(kind["credential"]["properties"]) == {"token"}
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get("/api/device-kinds")).status_code == 403


async def test_create_and_validate(
    make_client: ClientFactory, world: World, devices: DeviceRegistry, factory: Factory
) -> None:
    admin = await as_user(make_client, "site1-admin")
    response = await admin.post(
        TARGETS, json=target_body(world.site1, host="FW1.Example.COM.", ip="10.16.0.5")
    )
    assert response.status_code == 201, response.text
    target = response.json()
    assert target["tenant_id"] == str(world.acme.id)
    assert (target["host"], target["port"], target["ip"]) == ("fw1.example.com", 8443, "10.16.0.5")
    assert target["params"] == {"vdom": "root"}
    assert (target["credential_set"], target["credential_set_at"]) == (False, None)
    assert (target["locked_at"], target["binding_count"]) == (None, 0)

    [audit] = await factory.audit("target.create")
    assert audit.result == AuditResult.SUCCESS
    assert (audit.tenant_id, audit.site_id) == (world.acme.id, world.site1.id)
    assert audit.object_id == target["id"]
    assert audit.details["params"] == {"vdom": "root"}

    cases: list[tuple[dict[str, Any], int, Any]] = [
        (target_body(world.site1), 409, "target_name_taken"),
        (target_body(world.site1, "x", kind="unknown"), 422, "target_kind_unknown"),
        (target_body(world.site1, "x", host="bad host!"), 422, "target_host_invalid"),
        (target_body(world.site1, "x", host="*.example.com"), 422, "target_host_invalid"),
        (target_body(world.site1, "x", ip="10.16.0.999"), 422, "target_ip_invalid"),
        (
            target_body(world.site1, "x", params={"vdom": "Bad VDOM!"}),
            422,
            {"code": "target_params_invalid", "fields": ["vdom"]},
        ),
        (
            target_body(world.site1, "x", params={"other": 1}),
            422,
            {"code": "target_params_invalid", "fields": ["other"]},
        ),
    ]
    for body, code, detail in cases:
        response = await admin.post(TARGETS, json=body)
        assert (response.status_code, response.json()["detail"]) == (code, detail), body
        assert "Bad VDOM!" not in response.text
    # Port out of range and unknown fields are refused by the schema.
    assert (
        await admin.post(TARGETS, json=target_body(world.site1, "x", port=0))
    ).status_code == 422
    assert (
        await admin.post(TARGETS, json=target_body(world.site1, "x", credential="x"))
    ).status_code == 422
    failures = [a for a in await factory.audit("target.create") if a.result == AuditResult.FAILURE]
    assert {a.reason for a in failures} >= {"target_name_taken", "target_params_invalid"}


async def test_scope_and_permissions(
    make_client: ClientFactory, world: World, devices: DeviceRegistry, factory: Factory
) -> None:
    acme = await as_user(make_client, "acme-admin")
    t1 = await new_target(acme, world.site1, "fw1")
    t2 = await new_target(acme, world.site2, "fw2")
    beta = await as_user(make_client, "beta-admin")
    tb = await new_target(beta, world.beta_site, "beta-fw")

    async def ids(client: AsyncClient, **params: str) -> set[str]:
        response = await client.get(TARGETS, params=params)
        assert response.status_code == 200, response.text
        return {t["id"] for t in response.json()}

    root = await as_user(make_client, "root")
    assert await ids(root) == {t1, t2, tb}
    assert await ids(root, tenant_id=str(world.beta.id)) == {tb}
    assert await ids(acme) == {t1, t2}
    assert await ids(acme, site_id=str(world.site2.id)) == {t2}
    assert await ids(acme, kind="other") == set()
    assert await ids(beta) == {tb}

    site1 = await as_user(make_client, "site1-admin")
    site1_ro = await as_user(make_client, "site1-ro")
    for client in (site1, site1_ro):
        assert await ids(client) == {t1}
        # Another Site's or tenant's targets do not exist for them.
        for other in (t2, tb):
            assert (await client.get(f"{TARGETS}/{other}")).status_code == 404
    for other in (t2, tb):
        assert (await site1.patch(f"{TARGETS}/{other}", json={"port": 443})).status_code == 404
        assert (await site1.delete(f"{TARGETS}/{other}")).status_code == 404
    # A Site administrator cannot place a target in another Site; nobody in another tenant.
    assert (await site1.post(TARGETS, json=target_body(world.site2, "x"))).status_code == 404
    assert (await acme.post(TARGETS, json=target_body(world.beta_site, "x"))).status_code == 404
    assert (await beta.get(f"{TARGETS}/{t1}")).status_code == 404
    assert (await beta.put(f"{TARGETS}/{t1}/credential", json={"credential": {}})).status_code == (
        404
    )

    # Readers and operators read but cannot change; auditors do not read.
    for name in ("acme-ro", "acme-op"):
        client = await as_user(make_client, name)
        assert await ids(client) == {t1, t2}
        assert (await client.patch(f"{TARGETS}/{t1}", json={"port": 443})).status_code == 403
        assert (await client.delete(f"{TARGETS}/{t1}")).status_code == 403
        assert (await client.post(TARGETS, json=target_body(world.site1, "x"))).status_code == 403
    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.get(TARGETS)).status_code == 403
    assert (await auditor.get(f"{TARGETS}/{t1}")).status_code == 403

    denied = [a for a in await factory.audit("target.update") if a.result == AuditResult.FAILURE]
    assert {a.reason for a in denied} == {"not_found", "forbidden"}


async def test_update_and_move(
    make_client: ClientFactory, world: World, devices: DeviceRegistry, factory: Factory
) -> None:
    acme = await as_user(make_client, "acme-admin")
    t1 = await new_target(acme, world.site1, "fw1", host="fw1.example.com", ip="10.16.0.5")
    await new_target(acme, world.site1, "fw-other")
    response = await acme.patch(
        f"{TARGETS}/{t1}",
        json={"name": "fw1-renamed", "port": 10443, "ip": None, "params": {"vdom": "dmz"}},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["name"], body["port"], body["ip"], body["params"]) == (
        "fw1-renamed",
        10443,
        None,
        {"vdom": "dmz"},
    )
    [audit] = await factory.audit("target.update")
    assert audit.details["changes"]["ip"] == {"old": "10.16.0.5", "new": None}
    assert audit.details["changes"]["port"] == {"old": 8443, "new": 10443}

    assert (await acme.patch(f"{TARGETS}/{t1}", json={"name": "fw-other"})).status_code == 409
    response = await acme.patch(f"{TARGETS}/{t1}", json={"kind": "other"})
    assert response.status_code == 422  # the kind never changes

    # Moving to another Site: both Sites must be the caller's; the audit has a record for each.
    site1 = await as_user(make_client, "site1-admin")
    assert (
        await site1.patch(f"{TARGETS}/{t1}", json={"site_id": str(world.site2.id)})
    ).status_code == 404
    response = await acme.patch(f"{TARGETS}/{t1}", json={"site_id": str(world.site2.id)})
    assert response.status_code == 200, response.text
    moved = [a for a in await factory.audit("target.update") if a.result == AuditResult.SUCCESS]
    assert {a.site_id for a in moved[-2:]} == {world.site1.id, world.site2.id}
    assert (
        await acme.patch(f"{TARGETS}/{t1}", json={"site_id": str(world.beta_site.id)})
    ).status_code == 404


async def test_credential_is_write_only(
    make_client: ClientFactory,
    world: World,
    devices: DeviceRegistry,
    factory: Factory,
    vault: Vault,
) -> None:
    admin = await as_user(make_client, "site1-admin")
    t1 = await new_target(admin, world.site1)
    url = f"{TARGETS}/{t1}/credential"

    response = await admin.put(url, json={"credential": {"token": TOKEN}})
    assert response.status_code == 204, response.text
    response = await admin.put(url, json={"credential": {"token": TOKEN + "-2"}})
    assert response.status_code == 204, response.text

    target = (await admin.get(f"{TARGETS}/{t1}")).json()
    assert target["credential_set"] is True
    assert target["credential_set_at"] is not None
    listing = await admin.get(TARGETS)
    for text in (json.dumps(target), listing.text):
        assert TOKEN not in text

    # Sealed for this tenant and target only.
    async with factory.sessionmaker() as db:
        row = await db.get(Target, uuid.UUID(t1))
        assert row is not None
        assert row.credential_enc is not None
        assert TOKEN.encode() not in row.credential_enc
        ref = TargetCredentialRef(tenant_id=row.tenant_id, target_id=row.id)
        plain = open_target_credential(vault, ref, row.credential_enc)
        assert json.loads(plain) == {"token": TOKEN + "-2"}

    # Invalid credentials name the field, never the value.
    for bad in ({"token": "short"}, {"token": TOKEN, "password": TOKEN}, {}):
        response = await admin.put(url, json={"credential": bad})
        assert response.status_code == 422
        assert response.json()["detail"]["code"] == "target_credential_invalid"
        assert TOKEN not in response.text
        assert "short" not in response.text
    response = await admin.put(url, json={"credential": {"token": TOKEN}, "extra": TOKEN})
    assert response.status_code == 422
    assert TOKEN not in response.text

    ro = await as_user(make_client, "site1-ro")
    assert (await ro.put(url, json={"credential": {"token": TOKEN}})).status_code == 403

    audits = await factory.audit("target.credential_update")
    assert [a.result for a in audits].count(AuditResult.SUCCESS) == 2
    assert [a.details.get("replaced") for a in audits[:2]] == [False, True]
    for audit in await factory.audit():
        assert TOKEN not in json.dumps(audit.details)
        assert TOKEN not in (audit.reason or "")


async def test_bindings_and_certificate_scope(
    make_client: ClientFactory, world: World, devices: DeviceRegistry, factory: Factory
) -> None:
    acme = await as_user(make_client, "acme-admin")
    shared = await created_id(acme, "shared.example.com")
    on_site1 = await created_id(acme, "site1.example.com", [world.site1.id])
    on_site2 = await created_id(acme, "site2.example.com", [world.site2.id])
    beta = await as_user(make_client, "beta-admin")
    beta_cert = await created_id(beta, "beta.example.com")
    t1 = await new_target(acme, world.site1)
    url = f"{TARGETS}/{t1}/bindings"

    site1 = await as_user(make_client, "site1-admin")
    response = await site1.post(
        url,
        json={
            "service": "management",
            "certificate_id": shared,
            "confirm": "fw1.example.com@10.16.0.5:8443",
        },
    )
    assert response.status_code == 201, response.text
    management = response.json()
    assert (management["target_name"], management["certificate_name"]) == (
        "fw1",
        "shared.example.com",
    )
    assert management["site_id"] == str(world.site1.id)
    assert management["current_version_id"] is None
    response = await site1.post(url, json={"service": "sslvpn", "certificate_id": on_site1})
    assert response.status_code == 201, response.text
    sslvpn = response.json()

    cases: list[tuple[dict[str, Any], int, str]] = [
        ({"service": "management", "certificate_id": on_site1}, 409, "binding_service_taken"),
        ({"service": "webui", "certificate_id": shared}, 422, "binding_service_unsupported"),
        ({"service": "sslvpn", "certificate_id": on_site2}, 404, "not_found"),
        ({"service": "sslvpn", "certificate_id": beta_cert}, 404, "not_found"),
        (
            {"service": "sslvpn", "certificate_id": shared, "confirm": "a b"},
            422,
            "binding_confirm_invalid",
        ),
    ]
    for body, code, detail in cases:
        response = await site1.post(url, json=body)
        assert (response.status_code, response.json()["detail"]) == (code, detail), body
    # The tenant administrator reads the Site 2 certificate, but it is not for Site 1 (W2-b);
    # the system administrator reads Beta's, but it is another tenant's.
    response = await acme.patch(f"/api/bindings/{sslvpn['id']}", json={"certificate_id": on_site2})
    assert response.json()["detail"] == "binding_certificate_out_of_scope"
    root = await as_user(make_client, "root")
    response = await root.patch(f"/api/bindings/{sslvpn['id']}", json={"certificate_id": beta_cert})
    assert response.json()["detail"] == "binding_certificate_out_of_scope"

    bindings = (await site1.get(url)).json()
    assert [b["service"] for b in bindings] == ["management", "sslvpn"]
    assert (await site1.get(f"{TARGETS}/{t1}")).json()["binding_count"] == 2

    # Changing the certificate clears the current version (a version of the old certificate).
    async with factory.sessionmaker() as db:
        version = await db.scalar(
            select(CertVersion.id).where(CertVersion.certificate_id == uuid.UUID(shared))
        )
        await db.execute(
            update(Binding)
            .where(Binding.id == uuid.UUID(management["id"]))
            .values(current_version_id=version)
        )
        await db.commit()
    response = await site1.patch(
        f"/api/bindings/{management['id']}", json={"certificate_id": on_site1, "confirm": None}
    )
    assert response.status_code == 200, response.text
    changed = response.json()
    assert (changed["certificate_id"], changed["confirm"], changed["current_version_id"]) == (
        on_site1,
        None,
        None,
    )
    [audit] = [a for a in await factory.audit("binding.update") if a.result == AuditResult.SUCCESS]
    assert audit.details["changes"]["confirm"]["new"] is None
    assert audit.site_id == world.site1.id

    # Certificate detail: bindings on the targets the caller can read.
    response = await acme.get(f"/api/certificates/{on_site1}/bindings")
    assert {b["service"] for b in response.json()} == {"management", "sslvpn"}
    site2 = await as_user(make_client, "site2-admin")
    response = await site2.get(f"/api/certificates/{shared}/bindings")
    assert (response.status_code, response.json()) == (200, [])
    assert (await site2.get(f"/api/certificates/{on_site1}/bindings")).status_code == 404
    assert (await beta.get(f"/api/certificates/{on_site1}/bindings")).status_code == 404

    # Out of scope: 404; readable without target.manage: 403.
    for client in (site2, beta):
        assert (await client.get(url)).status_code == 404
        assert (
            await client.patch(f"/api/bindings/{sslvpn['id']}", json={"confirm": None})
        ).status_code == 404
        assert (await client.delete(f"/api/bindings/{sslvpn['id']}")).status_code == 404
    ro = await as_user(make_client, "acme-ro")
    assert (await ro.get(url)).status_code == 200
    assert (await ro.delete(f"/api/bindings/{sslvpn['id']}")).status_code == 403
    assert (
        await ro.post(url, json={"service": "sslvpn", "certificate_id": shared})
    ).status_code == 403

    assert (await site1.delete(f"/api/bindings/{sslvpn['id']}")).status_code == 204
    deletes = await factory.audit("binding.delete")
    assert [(a.result, a.reason) for a in deletes] == [
        (AuditResult.FAILURE, "not_found"),
        (AuditResult.FAILURE, "not_found"),
        (AuditResult.FAILURE, "forbidden"),
        (AuditResult.SUCCESS, None),
    ]
    assert deletes[-1].details["service"] == "sslvpn"
    assert [b["service"] for b in (await site1.get(url)).json()] == ["management"]


async def test_move_keeps_binding_scope(
    make_client: ClientFactory, world: World, devices: DeviceRegistry
) -> None:
    """A target whose binding uses a Site 1 certificate cannot move to Site 2 (W2-b)."""
    acme = await as_user(make_client, "acme-admin")
    on_site1 = await created_id(acme, "site1.example.com", [world.site1.id])
    both = await created_id(acme, "both.example.com", [world.site1.id, world.site2.id])
    t1 = await new_target(acme, world.site1)
    response = await acme.post(
        f"{TARGETS}/{t1}/bindings", json={"service": "management", "certificate_id": on_site1}
    )
    assert response.status_code == 201, response.text
    binding = response.json()["id"]
    move = {"site_id": str(world.site2.id)}
    response = await acme.patch(f"{TARGETS}/{t1}", json=move)
    assert (response.status_code, response.json()["detail"]) == (
        422,
        "binding_certificate_out_of_scope",
    )
    response = await acme.patch(f"/api/bindings/{binding}", json={"certificate_id": both})
    assert response.status_code == 200, response.text
    assert (await acme.patch(f"{TARGETS}/{t1}", json=move)).status_code == 200


async def test_delete_target_and_site(
    make_client: ClientFactory, world: World, devices: DeviceRegistry, factory: Factory
) -> None:
    acme = await as_user(make_client, "acme-admin")
    shared = await created_id(acme, "shared.example.com")
    t1 = await new_target(acme, world.site1)
    response = await acme.post(
        f"{TARGETS}/{t1}/bindings", json={"service": "management", "certificate_id": shared}
    )
    assert response.status_code == 201, response.text

    # A Site with targets cannot be deleted.
    response = await acme.delete(f"/api/sites/{world.site1.id}")
    assert (response.status_code, response.json()["detail"]) == (409, "site_has_targets")

    assert (await acme.delete(f"{TARGETS}/{t1}")).status_code == 204
    assert (await acme.get(f"{TARGETS}/{t1}")).status_code == 404
    async with factory.sessionmaker() as db:
        assert list(await db.scalars(select(Binding))) == []
    [audit] = await factory.audit("target.delete")
    assert audit.details == {"name": "fw1", "kind": "fakegate", "bindings": ["management"]}
    # The certificate stays.
    assert (await acme.get(f"/api/certificates/{shared}")).status_code == 200
    assert (await acme.delete(f"/api/sites/{world.site1.id}")).status_code == 204
