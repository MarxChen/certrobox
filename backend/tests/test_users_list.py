"""User list search / filters and roles; per-grant permissions in /api/me."""

from httpx import AsyncClient
from sqlalchemy import update

from app.auth.rbac import ROLE_PERMISSIONS
from app.models import Role, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


async def _usernames(client: AsyncClient, query: str = "") -> list[str]:
    response = await client.get(f"/api/users{query}")
    assert response.status_code == 200, response.text
    return [u["username"] for u in response.json()]


async def test_search_and_filters(make_client: ClientFactory, factory: Factory) -> None:
    tenant = await factory.tenant("T")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("alice", tenant=tenant)
    await factory.user("bob_x", tenant=tenant)
    async with factory.sessionmaker() as db:
        await db.execute(
            update(User)
            .where(User.username == "bob_x")
            .values(display_name="Robert Alison", email="rob@example.com", is_active=False)
        )
        await db.commit()
    client = make_client()
    await login(client, "root")

    assert await _usernames(client) == ["alice", "bob_x", "root"]
    assert await _usernames(client, "?q=ALI") == ["alice", "bob_x"]  # username or display name
    assert await _usernames(client, "?q=example.com") == ["bob_x"]
    assert await _usernames(client, "?q=b_") == ["bob_x"]
    assert await _usernames(client, "?q=%25") == []  # "%" is literal
    assert await _usernames(client, "?is_active=false") == ["bob_x"]
    assert await _usernames(client, "?platform=true") == ["root"]
    assert await _usernames(client, f"?tenant_id={tenant.id}&is_active=true") == ["alice"]


async def test_list_includes_roles(make_client: ClientFactory, factory: Factory) -> None:
    tenant = await factory.tenant("T")
    site = await factory.site(tenant, "DC")
    await factory.user("admin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user(
        "multi", tenant=tenant, roles=[(Role.READONLY, None), (Role.SITE_ADMIN, site)]
    )
    await factory.user("none", tenant=tenant)
    client = make_client()
    await login(client, "admin")
    users = {u["username"]: u for u in (await client.get("/api/users")).json()}
    assert [(r["role"], r["site_id"]) for r in users["multi"]["roles"]] == [
        ("readonly", None),
        ("site_admin", str(site.id)),
    ]
    assert all(r["tenant_id"] == str(tenant.id) for r in users["multi"]["roles"])
    assert users["none"]["roles"] == []
    assert "password_hash" not in users["admin"]
    assert "totp_secret_enc" not in users["admin"]


async def test_me_grants_carry_their_permissions(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant = await factory.tenant("T")
    site = await factory.site(tenant, "DC")
    await factory.user("u", tenant=tenant, roles=[(Role.AUDITOR, None), (Role.SITE_ADMIN, site)])
    client = make_client()
    await login(client, "u")
    me = (await client.get("/api/me")).json()
    grants = {g["role"]: g for g in me["roles"]}
    assert grants["auditor"]["permissions"] == ["audit.read"]
    assert grants["site_admin"]["permissions"] == sorted(ROLE_PERMISSIONS[Role.SITE_ADMIN])
    assert grants["site_admin"]["site_id"] == str(site.id)
    assert set(me["permissions"]) == set(ROLE_PERMISSIONS[Role.AUDITOR]) | set(
        ROLE_PERMISSIONS[Role.SITE_ADMIN]
    )
