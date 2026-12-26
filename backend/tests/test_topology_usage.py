"""Scope usage on the topology views (M5 WP-2e): each binding carries where its scope is used on
the device (for example the server policies using an SNI configuration), taken from its target's
last device read (``target_inventory``, M5 WP-2b). Stored data only, no device call; matched by
service and scope; only targets the caller can read; never across organizations."""

import uuid
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy.exc import IntegrityError

from app.agent.protocol import ScopeOptionRecord
from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.core.config import Settings
from app.models import Role, Site, Target, TargetInventory
from app.push.last_read import _profiles
from tests.cert_api_helpers import created_id, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


class FakeCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: SecretStr = Field(min_length=8, max_length=200)


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SniScope(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    sni: str
    domain: str


class PolicyScope(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    policy: str


FAKE = DeviceDefinition(
    kind="fakeweb",
    default_port=443,
    services=("management", "server_policy", "sni"),
    credential=FakeCredential,
    params=NoParams,
    scopes={"server_policy": PolicyScope, "sni": SniScope},
)

READ_AT = datetime(2026, 12, 21, 1, 19, 47, tzinfo=UTC)
SNI_A = {"sni": "SNI_a", "domain": ".*"}


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture
def devices(app: FastAPI) -> DeviceRegistry:
    registry = DeviceRegistry([FAKE])
    app.state.resources = replace(app.state.resources, devices=registry)
    return registry


@pytest.fixture
async def sites(factory: Factory, devices: DeviceRegistry) -> tuple[Site, Site]:
    """Acme's site and Beta's site, with an organization administrator each and a Beta Site
    administrator."""
    acme = await factory.tenant("Acme")
    acme_site = await factory.site(acme, "DC1")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    beta = await factory.tenant("Beta")
    beta_site = await factory.site(beta, "Beta DC")
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("beta-site", tenant=beta, roles=[(Role.SITE_ADMIN, beta_site)])
    return acme_site, beta_site


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def new_target(client: AsyncClient, site: Site, name: str) -> str:
    response = await client.post(
        "/api/targets",
        json={"site_id": str(site.id), "name": name, "kind": "fakeweb", "host": "10.16.0.161"},
    )
    assert response.status_code == 201, response.text
    target_id: str = response.json()["id"]
    return target_id


async def new_binding(
    client: AsyncClient, target: str, service: str, cert: str, scope: dict[str, str] | None
) -> None:
    body: dict[str, Any] = {"service": service, "certificate_id": cert}
    if scope is not None:
        body["scope"] = scope
    response = await client.post(f"/api/targets/{target}/bindings", json=body)
    assert response.status_code == 201, response.text


async def store_read(
    factory: Factory, target_id: str, data: dict[str, Any], tenant_id: uuid.UUID | None = None
) -> None:
    """Store a device read for the target, under the target's organization unless another is
    given (a row that should never exist, used to prove the guard)."""
    async with factory.sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(target_id))
        assert target is not None
        db.add(
            TargetInventory(
                target_id=target.id,
                tenant_id=tenant_id or target.tenant_id,
                data=data,
                read_at=READ_AT,
            )
        )
        await db.commit()


def read_of(*, sni_used_by: list[str]) -> dict[str, Any]:
    """A stored device read like FortiWeb's: two SNI domains and one server policy."""
    return {
        "scopes": {
            "server_policy": [{"scope": {"policy": "policy_161"}, "details": {}, "used_by": []}],
            "sni": [
                {"scope": SNI_A, "details": {}, "used_by": sni_used_by},
                {
                    "scope": {"sni": "SNI_b", "domain": "b.example.com"},
                    "details": {},
                    "used_by": [],
                },
            ],
        },
        "objects": [],
        "truncated": False,
    }


def usage_by_key(body: dict[str, Any]) -> dict[str, Any]:
    """Each binding's usage, keyed "target/service/scope values"."""
    usage: dict[str, Any] = {}
    for b in body["bindings"]:
        values = ",".join(sorted((b["scope"] or {}).values()))
        usage[f"{b['target_name']}/{b['service']}/{values}"] = b["usage"]
    return usage


def used_by(body: dict[str, Any]) -> list[list[str] | None]:
    return [b["usage"] and b["usage"]["used_by"] for b in body["bindings"]]


async def test_usage_from_the_last_device_read(
    make_client: ClientFactory, factory: Factory, sites: tuple[Site, Site]
) -> None:
    site, _ = sites
    admin = await as_user(make_client, "acme-admin")
    cert = await created_id(admin, "www.example.com")
    fwb = await new_target(admin, site, "fwb")
    unread = await new_target(admin, site, "fwb-unread")
    await new_binding(admin, fwb, "sni", cert, SNI_A)
    await new_binding(admin, fwb, "sni", cert, {"sni": "SNI_b", "domain": "b.example.com"})
    # A scope the read does not list (made after the read, or renamed on the device).
    await new_binding(admin, fwb, "sni", cert, {"sni": "SNI_c", "domain": ".*"})
    await new_binding(admin, fwb, "server_policy", cert, {"policy": "policy_161"})
    await new_binding(admin, fwb, "management", cert, None)
    await new_binding(admin, unread, "sni", cert, SNI_A)
    await store_read(factory, fwb, read_of(sni_used_by=["policy_161", "policy_162"]))
    audits = len(await factory.audit())

    for url in (
        f"/api/topology/certificates/{cert}",
        f"/api/topology/targets/{fwb}",
        "/api/topology/overview",
    ):
        response = await admin.get(url)
        assert response.status_code == 200, response.text
        usage = usage_by_key(response.json())
        used = usage["fwb/sni/.*,SNI_a"]
        assert used["used_by"] == ["policy_161", "policy_162"]
        assert datetime.fromisoformat(used["read_at"]) == READ_AT
        # Listed but used by no policy: an empty list, not null.
        assert usage["fwb/sni/SNI_b,b.example.com"]["used_by"] == []
        assert usage["fwb/sni/.*,SNI_c"] is None
        # The server policy option is listed; the device names no users for it.
        assert usage["fwb/server_policy/policy_161"]["used_by"] == []
        assert usage["fwb/management/"] is None
        if "fwb-unread/sni/.*,SNI_a" in usage:
            assert usage["fwb-unread/sni/.*,SNI_a"] is None

    # Reads are not audited (M1a).
    assert len(await factory.audit()) == audits


async def test_usage_tells_where_each_user_listens(
    make_client: ClientFactory, factory: Factory, sites: tuple[Site, Site]
) -> None:
    """M5 WP-4l: the address and the SNI setting beside each name; null for those the read does
    not tell or had no room for, nothing at all for a read without these details."""
    site, _ = sites
    admin = await as_user(make_client, "acme-admin")
    cert = await created_id(admin, "www.example.com")
    fwb = await new_target(admin, site, "fwb")
    await new_binding(admin, fwb, "sni", cert, SNI_A)
    await new_binding(admin, fwb, "sni", cert, {"sni": "SNI_b", "domain": "b.example.com"})
    read = read_of(sni_used_by=["vs-1", "vs-2", "vs-3", "vs-4"])
    read["scopes"]["sni"][0]["details"] = {
        "addresses": "172.16.0.63:443;;[2001:db8::1]:80-90 100;...",
        "client_sni": "enable;disable;",
    }
    await store_read(factory, fwb, read)
    response = await admin.get(f"/api/targets/{fwb}/bindings")
    assert response.status_code == 200, response.text
    usage = {b["scope"]["sni"]: b["usage"] for b in response.json()}
    assert usage["SNI_a"]["addresses"] == [
        "172.16.0.63:443",
        None,
        "[2001:db8::1]:80-90 100",
        None,
    ]
    assert usage["SNI_a"]["client_sni"] == [True, False, None, None]
    assert (usage["SNI_b"]["addresses"], usage["SNI_b"]["client_sni"]) == ([], [])
    assert usage["SNI_a"]["profiles"] == []


@pytest.mark.parametrize(
    ("details", "vdom", "profiles"),
    [
        ({"profile": "ssl-1"}, "root", ["ssl-1", "ssl-1"]),
        # A group every VDOM shares: the read puts the VDOM in front.
        ({"profile": "root: ssl-1"}, "global", ["ssl-1", "ssl-1"]),
        ({"profile": "ssl-1, ssl-2", "server_profiles": "ssl-2;ssl-1"}, "root", ["ssl-2", "ssl-1"]),
        ({"profile": "ssl-1, ssl-2", "server_profiles": "ssl-2;..."}, "root", ["ssl-2", None]),
        # A read from before there was one for each.
        ({"profile": "ssl-1, ssl-2"}, "root", []),
        ({}, "root", []),
    ],
)
def test_profile_of_each_user(
    details: dict[str, str], vdom: str, profiles: list[str | None]
) -> None:
    """M5 WP-4m: the client SSL profile beside each name."""
    option = ScopeOptionRecord(scope={"vdom": vdom}, details=details, used_by=["vs-1", "vs-2"])
    assert _profiles(option) == profiles


async def test_unreadable_stored_read_is_skipped(
    make_client: ClientFactory, factory: Factory, sites: tuple[Site, Site]
) -> None:
    site, _ = sites
    admin = await as_user(make_client, "acme-admin")
    cert = await created_id(admin, "www.example.com")
    fwb = await new_target(admin, site, "fwb")
    await new_binding(admin, fwb, "sni", cert, SNI_A)
    await store_read(factory, fwb, {"scopes": {"sni": [{"scope": {}}]}})
    response = await admin.get(f"/api/topology/targets/{fwb}")
    assert response.status_code == 200, response.text
    assert used_by(response.json()) == [None]


async def test_usage_never_crosses_organizations(
    make_client: ClientFactory, factory: Factory, sites: tuple[Site, Site]
) -> None:
    acme_site, beta_site = sites
    admin = await as_user(make_client, "acme-admin")
    cert = await created_id(admin, "www.example.com")
    fwb = await new_target(admin, acme_site, "fwb")
    await new_binding(admin, fwb, "sni", cert, SNI_A)
    await store_read(factory, fwb, read_of(sni_used_by=["acme_policy"]))

    beta = await as_user(make_client, "beta-admin")
    assert (await beta.get(f"/api/topology/certificates/{cert}")).status_code == 404
    assert (await beta.get(f"/api/topology/targets/{fwb}")).status_code == 404
    overview = await beta.get("/api/topology/overview")
    assert overview.status_code == 200, overview.text
    assert overview.json()["bindings"] == []
    assert "acme_policy" not in overview.text

    # Beta's own target with the same scope gets Beta's read only.
    beta_cert = await created_id(beta, "www.beta.example.com")
    beta_target = await new_target(beta, beta_site, "fwb-beta")
    await new_binding(beta, beta_target, "sni", beta_cert, SNI_A)
    await store_read(factory, beta_target, read_of(sni_used_by=["beta_policy"]))
    site_admin = await as_user(make_client, "beta-site")
    for client in (beta, site_admin):
        body = (await client.get("/api/topology/overview")).json()
        assert used_by(body) == [["beta_policy"]]
    body = (await admin.get("/api/topology/overview")).json()
    assert used_by(body) == [["acme_policy"]]


async def test_read_cannot_be_stored_under_another_organization(
    make_client: ClientFactory, factory: Factory, sites: tuple[Site, Site]
) -> None:
    """The tenant column of a stored read must be its target's: the database refuses anything
    else (composite foreign key), so the topology never meets a read from another
    organization."""
    acme_site, beta_site = sites
    admin = await as_user(make_client, "acme-admin")
    fwb = await new_target(admin, acme_site, "fwb")
    with pytest.raises(IntegrityError):
        await store_read(factory, fwb, read_of(sni_used_by=["foreign"]), beta_site.tenant_id)
