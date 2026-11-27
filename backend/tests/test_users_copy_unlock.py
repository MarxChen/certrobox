"""Creating an account by copying another, creating with roles / a generated password, and
unlocking a locked account. Includes the tenant isolation of both."""

import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from httpx import AsyncClient

from app.auth.sessions import utcnow
from app.models import AuditResult, Role, Site, Tenant, User
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login

NEW_PASSWORD = "brand new passphrase"


@dataclass
class World:
    root: AsyncClient
    acme: Tenant
    globex: Tenant
    acme_dc: Site
    globex_dc: Site
    acme_admin: AsyncClient
    acme_reader: AsyncClient
    template: User


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    globex = await factory.tenant("Globex")
    acme_dc = await factory.site(acme, "acme-dc")
    globex_dc = await factory.site(globex, "globex-dc")
    policy = await factory.policy("Acme strict", tenant=acme, min_length=14)
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("acme-reader", tenant=acme, roles=[(Role.READONLY, None)])
    template = await factory.user(
        "template",
        tenant=acme,
        roles=[(Role.OPERATOR, acme_dc), (Role.READONLY, None)],
        trusted_ips=["198.51.100.0/24", "203.0.113.7/32"],
        totp_enabled=True,
        can_edit_own_trusted_ips=True,
        password_policy=policy,
    )
    await factory.set_user(
        template,
        failed_login_count=3,
        locked_until=utcnow() + timedelta(minutes=10),
        last_login_at=utcnow(),
    )
    clients = []
    for name in ("root", "acme-admin", "acme-reader"):
        client = make_client()
        await login(client, name)
        clients.append(client)
    return World(clients[0], acme, globex, acme_dc, globex_dc, clients[1], clients[2], template)


def _copy_body(world: World, **overrides: Any) -> dict[str, Any]:
    """What the dialog sends when copying ``template`` (fields re-entered by the admin)."""
    return {
        "username": "copy",
        "password": NEW_PASSWORD,
        "display_name": "Copy",
        "email": "copy@example.com",
        "tenant_id": str(world.acme.id),
        "password_policy_id": str(world.template.password_policy_id),
        "can_edit_own_trusted_ips": True,
        "roles": [
            {"role": "operator", "site_id": str(world.acme_dc.id)},
            {"role": "readonly", "site_id": None},
        ],
        "copied_from": str(world.template.id),
        "copy_trusted_ips": True,
        **overrides,
    }


async def _roles(client: AsyncClient, user_id: str) -> set[tuple[str, str | None]]:
    rows = (await client.get(f"/api/users/{user_id}/roles")).json()
    return {(r["role"], r["site_id"]) for r in rows}


# --- copy --------------------------------------------------------------------------------


async def test_copy_carries_roles_policy_and_trusted_ips_only(
    world: World, factory: Factory
) -> None:
    response = await world.acme_admin.post("/api/users", json=_copy_body(world))
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["generated_password"] is None
    assert created["tenant_id"] == str(world.acme.id)
    assert created["password_policy_id"] == str(world.template.password_policy_id)
    assert created["can_edit_own_trusted_ips"] is True
    # Never copied: TOTP, login history, lockout state.
    assert created["totp_enabled"] is False
    assert created["last_login_at"] is None
    assert created["locked_until"] is None
    assert created["must_change_password"] is True
    fresh = await factory.by_username("copy")
    assert fresh.totp_secret_enc is None
    assert fresh.failed_login_count == 0

    assert await _roles(world.acme_admin, created["id"]) == {
        ("operator", str(world.acme_dc.id)),
        ("readonly", None),
    }
    ips = (await world.acme_admin.get(f"/api/users/{created['id']}/trusted-ips")).json()
    assert sorted(e["network"] for e in ips["entries"]) == ["198.51.100.0/24", "203.0.113.7/32"]

    (row,) = await factory.audit("user.create")
    assert row.result is AuditResult.SUCCESS
    assert row.details["copied_from"] == str(world.template.id)
    assert row.details["copy_trusted_ips"] is True
    assert row.details["trusted_ips"] == ["198.51.100.0/24", "203.0.113.7/32"]
    assert NEW_PASSWORD not in str(row.details)


async def test_copy_without_trusted_ips(world: World) -> None:
    response = await world.acme_admin.post(
        "/api/users", json=_copy_body(world, copy_trusted_ips=False)
    )
    assert response.status_code == 201, response.text
    ips = (await world.acme_admin.get(f"/api/users/{response.json()['id']}/trusted-ips")).json()
    assert ips["entries"] == []


async def test_copy_with_generated_password(
    world: World, factory: Factory, make_client: ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    body = _copy_body(world, password=None, generate_password=True, copy_trusted_ips=False)
    response = await world.acme_admin.post("/api/users", json=body)
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    generated = response.json()["generated_password"]
    assert isinstance(generated, str)
    assert len(generated) >= 20
    assert generated not in caplog.text
    for row in await factory.audit():
        assert generated not in str(row.details)
    (row,) = await factory.audit("user.create")
    assert row.details["generated"] is True
    client = make_client()
    await login(client, "copy", generated)
    assert (await client.get("/api/me")).json()["restriction"] == "password_change_required"


async def test_password_source_is_exactly_one(world: World) -> None:
    for extra in (
        {"password": None},
        {"password": NEW_PASSWORD, "generate_password": True},
    ):
        response = await world.acme_admin.post("/api/users", json=_copy_body(world, **extra))
        assert response.status_code == 422
    alone = {**_copy_body(world), "copied_from": None}
    assert (await world.acme_admin.post("/api/users", json=alone)).status_code == 422


async def test_cannot_copy_another_tenants_account(
    world: World, factory: Factory, make_client: ClientFactory
) -> None:
    other = await factory.user(
        "globex-user", tenant=world.globex, roles=[(Role.OPERATOR, world.globex_dc)]
    )
    body = _copy_body(
        world,
        copied_from=str(other.id),
        roles=[{"role": "operator", "site_id": None}],
        password_policy_id=None,
    )
    response = await world.acme_admin.post("/api/users", json=body)
    # Invisible to an Acme administrator: same answer as a missing account.
    assert response.status_code == 404
    (row,) = await factory.audit("user.create")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "not_found")
    assert row.details["copied_from"] == str(other.id)
    assert (await world.root.get("/api/users", params={"q": "copy"})).json() == []


async def test_cannot_carry_an_account_into_another_tenant(world: World) -> None:
    # Even the system administrator cannot copy an Acme account into Globex.
    body = _copy_body(world, tenant_id=str(world.globex.id), roles=[], password_policy_id=None)
    response = await world.root.post("/api/users", json=body)
    assert response.status_code == 422
    assert response.json()["detail"] == "copy_tenant_mismatch"


async def test_roles_cannot_point_into_another_tenant(world: World) -> None:
    body = _copy_body(world, roles=[{"role": "operator", "site_id": str(world.globex_dc.id)}])
    for client in (world.acme_admin, world.root):
        response = await client.post("/api/users", json=body)
        assert response.status_code == 422
        assert response.json()["detail"] == "site_not_in_user_tenant"
    assert (await world.root.get("/api/users", params={"q": "copy"})).json() == []


async def test_roles_follow_the_assignment_rules(world: World) -> None:
    platform_role = _copy_body(world, roles=[{"role": "system_admin", "site_id": None}])
    response = await world.root.post("/api/users", json=platform_role)
    assert response.status_code == 422
    assert response.json()["detail"] == "tenant_account_cannot_be_system_admin"
    duplicate = _copy_body(
        world,
        roles=[{"role": "readonly", "site_id": None}, {"role": "readonly", "site_id": None}],
    )
    response = await world.acme_admin.post("/api/users", json=duplicate)
    assert response.status_code == 409
    assert response.json()["detail"] == "role_already_assigned"


async def test_copying_needs_user_manage(world: World) -> None:
    response = await world.acme_reader.post("/api/users", json=_copy_body(world))
    assert response.status_code == 403


async def test_plain_create_with_roles(world: World) -> None:
    body = {
        "username": "fresh",
        "password": NEW_PASSWORD,
        "tenant_id": str(world.acme.id),
        "roles": [{"role": "readonly", "site_id": str(world.acme_dc.id)}],
    }
    response = await world.acme_admin.post("/api/users", json=body)
    assert response.status_code == 201, response.text
    assert await _roles(world.acme_admin, response.json()["id"]) == {
        ("readonly", str(world.acme_dc.id))
    }


# --- unlock ------------------------------------------------------------------------------


async def test_unlock_clears_the_lockout_and_is_audited(
    world: World, factory: Factory, make_client: ClientFactory
) -> None:
    # Locked: even the right password is refused.
    client = make_client()
    refused = await client.post(
        "/api/auth/login", json={"username": "template", "password": PASSWORD}
    )
    assert refused.status_code == 401

    response = await world.acme_admin.post(f"/api/users/{world.template.id}/unlock")
    assert response.status_code == 200, response.text
    assert response.json()["locked_until"] is None
    fresh = await factory.reload(world.template)
    assert (fresh.locked_until, fresh.failed_login_count) == (None, 0)
    # TOTP and everything else are left alone.
    assert fresh.totp_enabled is True

    (row,) = await factory.audit("user.unlock")
    assert row.result is AuditResult.SUCCESS
    assert row.tenant_id == world.acme.id
    assert row.object_id == str(world.template.id)
    assert row.details["failed_login_count"] == 3
    assert row.details["locked_until"] is not None

    await login(client, "template", factory=factory, user=world.template)


async def test_unlock_is_tenant_scoped(world: World, factory: Factory) -> None:
    other = await factory.user("globex-user", tenant=world.globex)
    await factory.set_user(other, locked_until=utcnow() + timedelta(minutes=10))
    response = await world.acme_admin.post(f"/api/users/{other.id}/unlock")
    assert response.status_code == 404
    assert (await factory.reload(other)).locked_until is not None
    (row,) = await factory.audit("user.unlock")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "not_found")

    # Read access is not enough.
    denied = await world.acme_reader.post(f"/api/users/{world.template.id}/unlock")
    assert denied.status_code in (403, 404)
    assert (await factory.reload(world.template)).locked_until is not None

    # The system administrator may unlock anyone.
    assert (await world.root.post(f"/api/users/{other.id}/unlock")).status_code == 200
    assert (await factory.reload(other)).locked_until is None
