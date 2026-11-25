"""The last active system administrator cannot be disabled, demoted or deleted."""

import asyncio
from collections.abc import Awaitable, Callable

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import func, select, update

from app.models import AuditResult, Role, RoleAssignment, User
from app.services.admins import LastSystemAdminError, ensure_not_last_system_admin
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


async def _client(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


async def _role_id(client: AsyncClient, user: User) -> str:
    roles = (await client.get(f"/api/users/{user.id}/roles")).json()
    return str(next(r["id"] for r in roles if r["role"] == "system_admin"))


async def _set_active(factory: Factory, user: User, active: bool) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(update(User).where(User.id == user.id).values(is_active=active))
        await db.commit()


async def test_last_admin_cannot_demote_itself(
    make_client: ClientFactory, factory: Factory
) -> None:
    root = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = await _client(make_client, "root")
    response = await client.delete(f"/api/users/{root.id}/roles/{await _role_id(client, root)}")
    assert response.status_code == 409
    assert response.json() == {"detail": "last_system_admin"}
    (row,) = await factory.audit("role.remove")
    assert row.result is AuditResult.FAILURE
    assert row.reason == "last_system_admin"


async def test_demotion_allowed_while_another_active_admin_exists(
    make_client: ClientFactory, factory: Factory
) -> None:
    root = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    other = await factory.user("other", roles=[(Role.SYSTEM_ADMIN, None)])
    client = await _client(make_client, "root")
    response = await client.delete(f"/api/users/{other.id}/roles/{await _role_id(client, other)}")
    assert response.status_code == 204
    # Now root is alone and keeps the role.
    blocked = await client.delete(f"/api/users/{root.id}/roles/{await _role_id(client, root)}")
    assert blocked.status_code == 409


async def test_disabled_admins_do_not_count(make_client: ClientFactory, factory: Factory) -> None:
    root = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    other = await factory.user("other", roles=[(Role.SYSTEM_ADMIN, None)])
    await _set_active(factory, other, False)
    client = await _client(make_client, "root")
    response = await client.delete(f"/api/users/{root.id}/roles/{await _role_id(client, root)}")
    assert response.status_code == 409


async def test_admins_cannot_disable_or_delete_themselves(
    make_client: ClientFactory, factory: Factory
) -> None:
    root = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = await _client(make_client, "root")
    disable = await client.patch(f"/api/users/{root.id}", json={"is_active": False})
    assert disable.json() == {"detail": "cannot_disable_self"}
    delete = await client.delete(f"/api/users/{root.id}")
    assert delete.json() == {"detail": "cannot_delete_self"}


@pytest.mark.parametrize("second_active", [False, True])
async def test_guard_service(factory: Factory, second_active: bool) -> None:
    """Covers disable / delete / demote, which all call the same guard first."""
    root = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    other = await factory.user("other", roles=[(Role.SYSTEM_ADMIN, None)])
    await _set_active(factory, other, second_active)
    async with factory.sessionmaker() as db:
        if second_active:
            await ensure_not_last_system_admin(db, root.id)
        else:
            with pytest.raises(LastSystemAdminError):
                await ensure_not_last_system_admin(db, root.id)
        # Non-admin accounts are never blocked.
        plain = await factory.user("plain")
        await ensure_not_last_system_admin(db, plain.id)


Attack = Callable[[AsyncClient, User, str], Awaitable[Response]]


async def _demote(client: AsyncClient, target: User, role_id: str) -> Response:
    return await client.delete(f"/api/users/{target.id}/roles/{role_id}")


async def _disable(client: AsyncClient, target: User, _: str) -> Response:
    return await client.patch(f"/api/users/{target.id}", json={"is_active": False})


async def _delete(client: AsyncClient, target: User, _: str) -> Response:
    return await client.delete(f"/api/users/{target.id}")


@pytest.mark.parametrize("attack", [_demote, _disable, _delete])
async def test_two_admins_removing_each_other_concurrently(
    make_client: ClientFactory, factory: Factory, attack: Attack
) -> None:
    a = await factory.user("a", roles=[(Role.SYSTEM_ADMIN, None)])
    b = await factory.user("b", roles=[(Role.SYSTEM_ADMIN, None)])
    client_a = await _client(make_client, "a")
    client_b = await _client(make_client, "b")
    role_a, role_b = await _role_id(client_a, a), await _role_id(client_a, b)

    results = await asyncio.gather(attack(client_a, b, role_b), attack(client_b, a, role_a))
    codes = sorted(r.status_code for r in results)
    # Exactly one succeeds. Depending on timing the other is stopped by the guard (409), by
    # its own session having been revoked (401), or by its grants already being gone when they
    # were loaded, so the target is no longer visible (404).
    assert codes[0] in (200, 204)
    assert codes[1] in (401, 404, 409)

    async with factory.sessionmaker() as db:
        active_admins = await db.scalar(
            select(func.count(func.distinct(User.id)))
            .join(RoleAssignment, RoleAssignment.user_id == User.id)
            .where(RoleAssignment.role == Role.SYSTEM_ADMIN, User.is_active.is_(True))
        )
    assert active_admins == 1
