"""Cross-tenant isolation: accounts of tenant A can neither read nor change anything of tenant B.

Every role that tenant A can hold is tried against every tenant-B object the API exposes.
Objects in another tenant are answered with 404 (indistinguishable from "does not exist") and
lists never include them.
"""

from dataclasses import dataclass

import pytest
from httpx import AsyncClient

from app.models import ProviderType, Role, Site, Tenant, TenantIdp, User, UserIdentity
from tests.conftest import ClientFactory
from tests.helpers import Factory, login
from tests.sso_fixtures import SamlTestIdp
from tests.sso_helpers import saml_idp


@dataclass
class World:
    a: Tenant
    b: Tenant
    site_a: Site
    site_b: Site
    user_b: User
    admin_b: User
    platform: User


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    a, b = await factory.tenant("Tenant A"), await factory.tenant("Tenant B")
    site_a, site_b = await factory.site(a, "A-DC"), await factory.site(b, "B-DC")
    user_b = await factory.user("user-b", tenant=b, roles=[(Role.READONLY, None)])
    admin_b = await factory.user("admin-b", tenant=b, roles=[(Role.TENANT_ADMIN, None)])
    platform = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    # Tenant B activity, so B has audit records.
    client_b = make_client()
    await login(client_b, "admin-b")
    await client_b.patch(f"/api/sites/{site_b.id}", json={"description": "secret B"})
    return World(a, b, site_a, site_b, user_b, admin_b, platform)


A_ROLES = [
    ("tenant_admin", Role.TENANT_ADMIN, False),
    ("site_admin", Role.SITE_ADMIN, True),
    ("operator", Role.OPERATOR, False),
    ("operator_site", Role.OPERATOR, True),
    ("readonly", Role.READONLY, False),
    ("auditor", Role.AUDITOR, False),
]


@pytest.fixture(params=A_ROLES, ids=[r[0] for r in A_ROLES])
async def client_a(
    request: pytest.FixtureRequest, make_client: ClientFactory, factory: Factory, world: World
) -> AsyncClient:
    _, role, site_scoped = request.param
    await factory.user(
        "member-a", tenant=world.a, roles=[(role, world.site_a if site_scoped else None)]
    )
    client = make_client()
    await login(client, "member-a")
    return client


async def test_cannot_read_other_tenant_objects(client_a: AsyncClient, world: World) -> None:
    b = world
    for url in (
        f"/api/tenants/{b.b.id}",
        f"/api/tenants/{b.b.id}/sites",
        f"/api/sites/{b.site_b.id}",
        f"/api/users/{b.user_b.id}",
        f"/api/users/{b.user_b.id}/roles",
        f"/api/users/{b.user_b.id}/trusted-ips",
        f"/api/users/{b.platform.id}",
        f"/api/users/{b.platform.id}/trusted-ips",
    ):
        response = await client_a.get(url)
        assert response.status_code == 404, url
        assert response.json() == {"detail": "not_found"}, url


async def test_lists_never_include_other_tenant(client_a: AsyncClient, world: World) -> None:
    def ids(response_json: list[dict[str, str]]) -> set[str]:
        return {item["id"] for item in response_json}

    forbidden_ids = {str(world.b.id), str(world.site_b.id), str(world.user_b.id)}
    forbidden_ids |= {str(world.admin_b.id), str(world.platform.id)}
    for url in ("/api/tenants", "/api/sites", f"/api/sites?tenant_id={world.b.id}", "/api/users"):
        response = await client_a.get(url)
        assert response.status_code == 200, url
        assert not ids(response.json()) & forbidden_ids, url
    filtered = await client_a.get(f"/api/users?tenant_id={world.b.id}")
    assert filtered.json() == []


async def test_audit_log_is_tenant_scoped(client_a: AsyncClient, world: World) -> None:
    for query in ("", f"?tenant_id={world.b.id}", f"?actor_user_id={world.admin_b.id}"):
        response = await client_a.get(f"/api/audit-logs{query}")
        if response.status_code == 403:  # roles without audit.read
            continue
        assert response.status_code == 200
        for item in response.json()["items"]:
            assert item["tenant_id"] == str(world.a.id), item
            assert "secret B" not in str(item)


async def test_user_search_and_roles_stay_in_tenant(client_a: AsyncClient, world: World) -> None:
    for query in ("?q=b", "?q=admin", "?platform=true", "?q=root", "?is_active=true"):
        response = await client_a.get(f"/api/users{query}")
        assert response.status_code == 200, query
        for user in response.json():
            assert user["tenant_id"] == str(world.a.id), (query, user)
            assert all(r["tenant_id"] == str(world.a.id) for r in user["roles"]), user


async def test_audit_export_and_scopes_are_tenant_scoped(
    client_a: AsyncClient, world: World
) -> None:
    scopes = await client_a.get("/api/audit-logs/scopes")
    if scopes.status_code == 403:  # roles without audit.read
        assert (await client_a.get("/api/audit-logs/export.csv")).status_code == 403
        return
    body = scopes.json()
    assert body["platform"] is False
    assert [t["id"] for t in body["tenants"]] == [str(world.a.id)]
    assert {s["tenant_id"] for s in body["sites"]} == {str(world.a.id)}
    for query in ("", f"?tenant_id={world.b.id}", f"?site_id={world.site_b.id}", "?actor=admin-b"):
        response = await client_a.get(f"/api/audit-logs/export.csv{query}")
        assert response.status_code == 200, query
        assert "secret B" not in response.text
        assert str(world.b.id) not in response.text
        assert "B-DC" not in response.text
    for query in (f"?site_id={world.site_b.id}", "?actor=admin-b", "?include_access_logs=true"):
        items = (await client_a.get(f"/api/audit-logs{query}")).json()["items"]
        assert all(i["tenant_id"] == str(world.a.id) for i in items), query


async def test_cannot_change_other_tenant_objects(
    client_a: AsyncClient, world: World, factory: Factory
) -> None:
    b = world
    attempts = [
        ("PATCH", f"/api/tenants/{b.b.id}", {"name": "pwned"}),
        ("DELETE", f"/api/tenants/{b.b.id}", None),
        ("POST", f"/api/tenants/{b.b.id}/sites", {"name": "x", "kind": "unit"}),
        ("PATCH", f"/api/sites/{b.site_b.id}", {"name": "pwned"}),
        ("DELETE", f"/api/sites/{b.site_b.id}", None),
        ("PATCH", f"/api/users/{b.user_b.id}", {"is_active": False}),
        ("DELETE", f"/api/users/{b.user_b.id}", None),
        ("POST", f"/api/users/{b.user_b.id}/password", {"new_password": "x" * 20}),
        ("POST", f"/api/users/{b.user_b.id}/totp/reset", None),
        ("POST", f"/api/users/{b.user_b.id}/roles", {"role": "tenant_admin"}),
        ("PUT", f"/api/users/{b.user_b.id}/trusted-ips", {"entries": []}),
        ("PATCH", f"/api/users/{b.platform.id}", {"is_active": False}),
    ]
    for method, url, body in attempts:
        response = await client_a.request(method, url, json=body)
        assert response.status_code == 404, (method, url, response.text)

    # Creating an account inside tenant B, or a platform account, is refused too.
    in_b = await client_a.post(
        "/api/users", json={"username": "spy", "password": "x" * 20, "tenant_id": str(b.b.id)}
    )
    assert in_b.status_code == 404
    platform = await client_a.post("/api/users", json={"username": "spy", "password": "x" * 20})
    assert platform.status_code == 403

    # Nothing in tenant B changed, and every attempt was audited as a failure.
    async with factory.sessionmaker() as db:
        site_b = await db.get(Site, b.site_b.id)
        user_b = await db.get(User, b.user_b.id)
        tenant_b = await db.get(Tenant, b.b.id)
    assert site_b is not None
    assert site_b.name == "B-DC"
    assert user_b is not None
    assert user_b.is_active
    assert tenant_b is not None
    assert tenant_b.name == "Tenant B"
    member = await factory.by_username("member-a")
    failures = [
        r for r in await factory.audit() if r.actor_user_id == member.id and r.result == "failure"
    ]
    assert len(failures) == len(attempts) + 2


async def test_external_sources_and_identities_stay_in_tenant(
    client_a: AsyncClient, world: World, factory: Factory
) -> None:
    """Tenant B's sources, system-level sources and B's identity bindings are invisible."""
    idp_b = await saml_idp(factory, SamlTestIdp(), world.b, name="B SSO", domains=("b.test",))
    system = await saml_idp(factory, SamlTestIdp(), None, name="Staff", domains=("crx.test",))
    ext_b = await factory.user("ext-b", tenant=world.b, sso_only=True, email="ext@b.test")
    async with factory.sessionmaker() as db:
        ident = UserIdentity(
            user_id=ext_b.id,
            provider_type=ProviderType.SAML,
            provider_id=idp_b.id,
            subject="ext@b.test",
            email="ext@b.test",
        )
        db.add(ident)
        await db.commit()
        await db.refresh(ident)
    for other in (idp_b, system):
        for method, url in (
            ("GET", f"/api/identity-providers/{other.id}"),
            ("PATCH", f"/api/identity-providers/{other.id}"),
            ("DELETE", f"/api/identity-providers/{other.id}"),
            ("POST", f"/api/identity-providers/{other.id}/sp-key/rotate"),
            ("POST", f"/api/identity-providers/{other.id}/refresh"),
        ):
            body = {"enabled": False} if method == "PATCH" else None
            response = await client_a.request(method, url, json=body)
            assert response.status_code in (403, 404), (method, url)
            if response.status_code == 403:  # roles without idp.manage stop earlier
                continue
            assert response.json() == {"detail": "not_found"}, (method, url)
    listing = await client_a.get("/api/identity-providers")
    if listing.status_code == 200:
        assert {i["id"] for i in listing.json()} & {str(idp_b.id), str(system.id)} == set()
        for query in (f"?tenant_id={world.b.id}", "?level=system"):
            assert (await client_a.get(f"/api/identity-providers{query}")).json() == []
    assert (await client_a.get(f"/api/users/{ext_b.id}/identities")).status_code == 404
    unbind = await client_a.delete(f"/api/users/{ext_b.id}/identities/{ident.id}")
    assert unbind.status_code == 404
    # Creating a source in tenant B or at system level is refused.
    in_b = await client_a.post(
        "/api/identity-providers", json={"type": "oidc", "name": "x", "tenant_id": str(world.b.id)}
    )
    assert in_b.status_code == 404
    at_system = await client_a.post("/api/identity-providers", json={"type": "oidc", "name": "x"})
    assert at_system.status_code == 403
    async with factory.sessionmaker() as db:
        assert await db.get(UserIdentity, ident.id) is not None
        assert (await db.get(TenantIdp, idp_b.id)) is not None


async def test_site_scoped_role_sees_only_its_site(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    other_site_a = await factory.site(world.a, "A-DC2")
    await factory.user("site-op", tenant=world.a, roles=[(Role.SITE_ADMIN, world.site_a)])
    client = make_client()
    await login(client, "site-op")
    sites = (await client.get("/api/sites")).json()
    assert [s["id"] for s in sites] == [str(world.site_a.id)]
    assert (await client.get(f"/api/sites/{other_site_a.id}")).status_code == 404
    assert (
        await client.patch(f"/api/sites/{other_site_a.id}", json={"name": "x"})
    ).status_code == 404
    assert (
        await client.patch(f"/api/sites/{world.site_a.id}", json={"description": "ok"})
    ).status_code == 200
    # Its tenant is readable (tenant-level context), other tenants are not.
    assert (await client.get(f"/api/tenants/{world.a.id}")).status_code == 200
    assert (await client.get(f"/api/tenants/{world.b.id}")).status_code == 404


async def test_platform_admin_sees_everything(make_client: ClientFactory, world: World) -> None:
    client = make_client()
    await login(client, "root")
    tenants = {t["id"] for t in (await client.get("/api/tenants")).json()}
    assert {str(world.a.id), str(world.b.id)} <= tenants
    assert (await client.get(f"/api/sites/{world.site_b.id}")).status_code == 200
    logs = (await client.get(f"/api/audit-logs?tenant_id={world.b.id}")).json()["items"]
    assert logs
    assert all(item["tenant_id"] == str(world.b.id) for item in logs)
