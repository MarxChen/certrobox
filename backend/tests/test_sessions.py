"""Session revocation when an account's access changes; cookie attributes from one policy."""

from collections.abc import Awaitable, Callable

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select

from app.auth.cookies import CookiePolicy
from app.models import Role, Tenant, UserSession
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login

NEW_PASSWORD = "a brand new passphrase"


async def _two_sessions(
    make_client: ClientFactory, username: str
) -> tuple[AsyncClient, AsyncClient]:
    first, second = make_client(), make_client()
    await login(first, username)
    await login(second, username)
    return first, second


async def _all_revoked(factory: Factory, user_id: object, reason: str) -> None:
    async with factory.sessionmaker() as db:
        sessions = list(await db.scalars(select(UserSession).where(UserSession.user_id == user_id)))
    assert sessions
    assert all(s.revoked_at is not None for s in sessions)
    assert {s.revoked_reason for s in sessions} == {reason}


@pytest.fixture
async def setup(make_client: ClientFactory, factory: Factory) -> tuple[AsyncClient, Tenant]:
    tenant = await factory.tenant("T")
    await factory.user("admin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "admin")
    return admin, tenant


Action = Callable[[AsyncClient, str], Awaitable[int]]


async def _disable(admin: AsyncClient, user_id: str) -> int:
    return (await admin.patch(f"/api/users/{user_id}", json={"is_active": False})).status_code


async def _reset_password(admin: AsyncClient, user_id: str) -> int:
    response = await admin.post(
        f"/api/users/{user_id}/password", json={"new_password": NEW_PASSWORD}
    )
    return response.status_code


async def _add_role(admin: AsyncClient, user_id: str) -> int:
    return (await admin.post(f"/api/users/{user_id}/roles", json={"role": "auditor"})).status_code


async def _reset_totp(admin: AsyncClient, user_id: str) -> int:
    return (await admin.post(f"/api/users/{user_id}/totp/reset")).status_code


@pytest.mark.parametrize(
    ("action", "status", "reason"),
    [
        (_disable, 200, "account_disabled"),
        (_reset_password, 200, "password_reset"),
        (_add_role, 201, "roles_changed"),
        (_reset_totp, 204, "totp_reset"),
    ],
)
async def test_admin_changes_revoke_all_sessions(
    make_client: ClientFactory,
    factory: Factory,
    setup: tuple[AsyncClient, Tenant],
    action: Action,
    status: int,
    reason: str,
) -> None:
    admin, tenant = setup
    target = await factory.user("bob", tenant=tenant, roles=[(Role.READONLY, None)])
    first, second = await _two_sessions(make_client, "bob")

    assert await action(admin, str(target.id)) == status
    assert (await first.get("/api/me")).status_code == 401
    assert (await second.get("/api/me")).status_code == 401
    await _all_revoked(factory, target.id, reason)
    # The administrator's own session is untouched.
    assert (await admin.get("/api/me")).status_code == 200


async def test_role_removal_revokes_sessions(make_client: ClientFactory, factory: Factory) -> None:
    tenant = await factory.tenant("T")
    await factory.user("admin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    target = await factory.user("bob", tenant=tenant, roles=[(Role.READONLY, None)])
    admin = make_client()
    await login(admin, "admin")
    first, _ = await _two_sessions(make_client, "bob")
    (assignment,) = (await admin.get(f"/api/users/{target.id}/roles")).json()
    response = await admin.delete(f"/api/users/{target.id}/roles/{assignment['id']}")
    assert response.status_code == 204
    assert (await first.get("/api/me")).status_code == 401
    await _all_revoked(factory, target.id, "roles_changed")


async def test_own_password_change_revokes_every_session_including_current(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice")
    current, other = await _two_sessions(make_client, "alice")
    response = await current.post(
        "/api/me/password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 204
    cleared = response.headers.get_list("set-cookie")
    assert any(c.startswith("crx_session=") and "Max-Age=0" in c for c in cleared)
    assert (await other.get("/api/me")).status_code == 401
    await _all_revoked(factory, user.id, "password_changed")
    await login(make_client(), "alice", NEW_PASSWORD)


async def test_wrong_current_password_is_audited_and_changes_nothing(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    response = await client.post(
        "/api/me/password",
        json={"current_password": "not my password", "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 400
    (row,) = await factory.audit("user.password_change")
    assert row.reason == "invalid_password"
    assert (await client.get("/api/me")).status_code == 200


async def test_must_change_password_restricts_session(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice", must_change_password=True, roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "alice")
    me = (await client.get("/api/me")).json()
    assert me["restriction"] == "password_change_required"
    blocked = await client.get("/api/tenants")
    assert blocked.status_code == 403
    assert blocked.json() == {"detail": {"code": "password_change_required"}}
    response = await client.post(
        "/api/me/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    )
    assert response.status_code == 204
    fresh = make_client()
    await login(fresh, "alice", NEW_PASSWORD)
    assert (await fresh.get("/api/tenants")).status_code == 200


@pytest.mark.parametrize("samesite", ["strict", "lax"])
async def test_all_auth_cookies_follow_the_policy(
    app: FastAPI, make_client: ClientFactory, factory: Factory, samesite: str
) -> None:
    settings = app.state.resources.settings.model_copy(update={"session_cookie_samesite": samesite})
    policy = CookiePolicy.from_settings(settings)
    app.state.resources = type(app.state.resources)(
        settings=settings,
        sessionmaker=app.state.resources.sessionmaker,
        cookies=policy,
        vault=app.state.resources.vault,
        egress=app.state.resources.egress,
    )
    await factory.user("alice")
    client = make_client()
    login_response = await login(client, "alice")
    logout_response = await client.post("/api/auth/logout")
    cookies = login_response.headers.get_list("set-cookie") + logout_response.headers.get_list(
        "set-cookie"
    )
    assert len(cookies) == 4
    for cookie in cookies:
        assert f"SameSite={samesite}" in cookie
        assert "Secure" in cookie
