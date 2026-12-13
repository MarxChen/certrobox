"""Global search (UI v2 WP-5): grouped results, each group in its own list's scope (tenant and
Site filtering, cross-tenant invisible), the tenant / Site group for platform accounts only,
the per-group limit, 422 for short queries, and the ``q`` filter of the target and tenant lists.
Reads write no audit records (M1a)."""

from dataclasses import dataclass, replace
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.models import Role, Site
from tests.cert_api_helpers import created_id, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


FAKE = DeviceDefinition(
    kind="fakegate",
    default_port=8443,
    services=("management",),
    credential=FakeCredential,
    params=NoParams,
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
    site1: Site
    site2: Site
    shared: str
    on_site2: str
    beta_cert: str
    fw1: str
    fw2: str
    fwb: str


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def new_target(client: AsyncClient, site: Site, name: str, host: str) -> str:
    response = await client.post(
        "/api/targets",
        json={"site_id": str(site.id), "name": name, "kind": "fakegate", "host": host},
    )
    assert response.status_code == 201, response.text
    target_id: str = response.json()["id"]
    return target_id


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory, devices: DeviceRegistry) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    beta_site = await factory.site(beta, "Beta DC")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("platform-audit", roles=[(Role.AUDITOR, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    acme_admin = await as_user(make_client, "acme-admin")
    beta_admin = await as_user(make_client, "beta-admin")
    return World(
        site1=site1,
        site2=site2,
        shared=await created_id(acme_admin, "shared.example.com"),
        on_site2=await created_id(acme_admin, "site2.example.com", [site2.id]),
        beta_cert=await created_id(beta_admin, "beta.example.com"),
        fw1=await new_target(acme_admin, site1, "fw1", "10.16.0.5"),
        fw2=await new_target(acme_admin, site2, "fw2", "edge.lab.example"),
        fwb=await new_target(beta_admin, beta_site, "fw-beta", "10.16.0.9"),
    )


async def search(client: AsyncClient, q: str) -> dict[str, Any]:
    response = await client.get("/api/search", params={"q": q})
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def names(group: dict[str, Any]) -> list[str]:
    return [item["name"] for item in group["items"]]


async def test_groups_in_tenant_scope(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    admin = await as_user(make_client, "acme-admin")
    audits = len(await factory.audit())
    body = await search(admin, "example")
    assert body["q"] == "example"
    assert body["limit"] == 5
    assert names(body["certificates"]) == ["shared.example.com", "site2.example.com"]
    assert body["certificates"]["total"] == 2
    first = body["certificates"]["items"][0]
    assert first["tenant_name"] == "Acme"
    assert first["expiry_status"]
    assert first["subject_dn"]
    # The host of fw2 matches; Beta's certificate and target never appear.
    assert names(body["targets"]) == ["fw2"]
    assert body["targets"]["items"][0]["site_name"] == "DC2"
    # Tenant accounts get no tenant / Site group (W5-Q2 A).
    assert body["organizations"] is None
    assert len(await factory.audit()) == audits

    body = await search(admin, "  fw ")
    assert body["q"] == "fw"
    assert names(body["targets"]) == ["fw1", "fw2"]
    assert body["certificates"] == {"items": [], "total": 0}

    # IP address / host.
    assert names((await search(admin, "10.16.0"))["targets"]) == ["fw1"]


async def test_site_scope_and_other_tenant(make_client: ClientFactory, world: World) -> None:
    site1 = await as_user(make_client, "site1-admin")
    body = await search(site1, "example")
    # The Site 2 certificate and the Site 2 target are outside a Site 1 administrator's scope.
    assert names(body["certificates"]) == ["shared.example.com"]
    assert body["targets"]["total"] == 0
    assert names((await search(site1, "fw"))["targets"]) == ["fw1"]

    beta = await as_user(make_client, "beta-admin")
    body = await search(beta, "example")
    assert names(body["certificates"]) == ["beta.example.com"]
    assert names((await search(beta, "fw"))["targets"]) == ["fw-beta"]
    assert body["organizations"] is None


async def test_platform_accounts(make_client: ClientFactory, world: World) -> None:
    root = await as_user(make_client, "root")
    body = await search(root, "example")
    assert names(body["certificates"]) == [
        "beta.example.com",
        "shared.example.com",
        "site2.example.com",
    ]
    assert [c["tenant_name"] for c in body["certificates"]["items"]] == ["Beta", "Acme", "Acme"]
    body = await search(root, "DC")
    orgs = body["organizations"]
    assert [(o["kind"], o["name"], o["tenant_name"]) for o in orgs["items"]] == [
        ("site", "Beta DC", "Beta"),
        ("site", "DC1", "Acme"),
        ("site", "DC2", "Acme"),
    ]
    assert orgs["total"] == 3
    body = await search(root, "be")
    assert [(o["kind"], o["name"]) for o in body["organizations"]["items"]] == [
        ("tenant", "Beta"),
        ("site", "Beta DC"),
    ]

    # A platform auditor reads neither certificates nor tenants: empty groups, not an error.
    auditor = await as_user(make_client, "platform-audit")
    body = await search(auditor, "example")
    assert body["certificates"]["total"] == 0
    assert body["targets"]["total"] == 0
    assert body["organizations"] == {"items": [], "total": 0}


async def test_auditor_gets_empty_groups(make_client: ClientFactory, world: World) -> None:
    auditor = await as_user(make_client, "acme-audit")
    body = await search(auditor, "example")
    assert body["certificates"] == {"items": [], "total": 0}
    assert body["targets"] == {"items": [], "total": 0}
    assert body["organizations"] is None


async def test_limit_and_short_query(
    make_client: ClientFactory, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = await as_user(make_client, "acme-admin")
    for q in ("a", "  a  ", ""):
        response = await admin.get("/api/search", params={"q": q})
        assert response.status_code == 422, q
    response = await admin.get("/api/search", params={"q": "x" * 201})
    assert response.status_code == 422

    monkeypatch.setattr("app.api.routes.search.GROUP_LIMIT", 1)
    body = await search(admin, "example")
    assert names(body["certificates"]) == ["shared.example.com"]
    assert body["certificates"]["total"] == 2
    root = await as_user(make_client, "root")
    orgs = (await search(root, "DC"))["organizations"]
    assert (len(orgs["items"]), orgs["total"]) == (1, 3)


async def test_target_and_tenant_list_filters(make_client: ClientFactory, world: World) -> None:
    admin = await as_user(make_client, "acme-admin")
    response = await admin.get("/api/targets", params={"q": "edge.lab"})
    assert [t["name"] for t in response.json()] == ["fw2"]
    response = await admin.get("/api/targets", params={"q": "FW"})
    assert [t["name"] for t in response.json()] == ["fw1", "fw2"]
    response = await admin.get("/api/targets", params={"q": "fw-beta"})
    assert response.json() == []

    # A tenant matches by its own name or by one of its Sites the caller can read.
    response = await admin.get("/api/tenants", params={"q": "dc2"})
    assert [t["name"] for t in response.json()] == ["Acme"]
    response = await admin.get("/api/tenants", params={"q": "beta"})
    assert response.json() == []
    site1 = await as_user(make_client, "site1-admin")
    response = await site1.get("/api/tenants", params={"q": "DC2"})
    assert response.json() == []
    response = await site1.get("/api/tenants", params={"q": "DC1"})
    assert [t["name"] for t in response.json()] == ["Acme"]
    root = await as_user(make_client, "root")
    response = await root.get("/api/tenants", params={"q": "Beta DC"})
    assert [t["name"] for t in response.json()] == ["Beta"]
