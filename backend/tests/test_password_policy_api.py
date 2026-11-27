"""Password policy API: CRUD, defaults, tenant isolation, the tenant floor, and auditing."""

from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models import AuditResult, Role, Tenant, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

RULES: dict[str, Any] = {"min_length": 14, "lockout_max_failures": 5, "lockout_minutes": 15}


@dataclass
class World:
    root: AsyncClient
    acme: Tenant
    globex: Tenant
    acme_admin: AsyncClient
    globex_admin: AsyncClient


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    globex = await factory.tenant("Globex")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("globex-admin", tenant=globex, roles=[(Role.TENANT_ADMIN, None)])
    clients = []
    for name in ("root", "acme-admin", "globex-admin"):
        client = make_client()
        await login(client, name)
        clients.append(client)
    return World(clients[0], acme, globex, clients[1], clients[2])


async def _create(client: AsyncClient, tenant: Tenant | None, name: str, **rules: Any) -> Any:
    body = {**RULES, **rules, "name": name, "tenant_id": str(tenant.id) if tenant else None}
    return await client.post("/api/password-policies", json=body)


async def test_system_default_is_seeded(world: World) -> None:
    policies = (await world.root.get("/api/password-policies")).json()
    (default,) = [p for p in policies if p["is_default"] and p["tenant_id"] is None]
    assert default["name"] == "predefined-pwd-rule"
    assert default["description"] == "依據 NIST SP 800-63B"
    assert default["min_length"] == 12
    assert default["max_age_days"] == 0
    assert default["history_count"] == 0
    assert (default["lockout_max_failures"], default["lockout_minutes"]) == (5, 15)
    assert default["check_common_passwords"] is True
    assert default["check_username"] is True
    assert default["require_totp"] is False


async def test_tenant_admin_crud_own_tenant_and_audit(world: World, factory: Factory) -> None:
    created = await _create(world.acme_admin, world.acme, "Strict", min_symbol=1)
    assert created.status_code == 201, created.text
    policy = created.json()
    assert policy["tenant_id"] == str(world.acme.id)

    patched = await world.acme_admin.patch(
        f"/api/password-policies/{policy['id']}", json={"min_length": 16}
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["min_length"] == 16

    assert (
        await world.acme_admin.delete(f"/api/password-policies/{policy['id']}")
    ).status_code == 204

    (create,) = await factory.audit("password_policy.create")
    (change,) = await factory.audit("password_policy.update")
    (remove,) = await factory.audit("password_policy.delete")
    for row in (create, change, remove):
        assert row.result is AuditResult.SUCCESS
        assert row.tenant_id == world.acme.id
        assert row.object_id == policy["id"]
    assert change.details["changes"] == {"min_length": {"old": 14, "new": 16}}
    assert remove.details == {"name": "Strict"}


async def test_cross_tenant_policies_are_invisible(world: World, factory: Factory) -> None:
    globex_policy = (await _create(world.globex_admin, world.globex, "Globex only")).json()
    pid = globex_policy["id"]

    listed = (await world.acme_admin.get("/api/password-policies")).json()
    assert pid not in {p["id"] for p in listed}
    assert {p["tenant_id"] for p in listed} <= {None, str(world.acme.id)}
    filtered = await world.acme_admin.get(
        "/api/password-policies", params={"tenant_id": str(world.globex.id)}
    )
    assert {p["tenant_id"] for p in filtered.json()} == {None}

    for method, kwargs in (
        ("GET", {}),
        ("PATCH", {"json": {"min_length": 20}}),
        ("DELETE", {}),
    ):
        response = await world.acme_admin.request(method, f"/api/password-policies/{pid}", **kwargs)
        assert response.status_code == 404, (method, response.text)

    # Cannot create in another tenant either (the tenant itself is not visible).
    assert (await _create(world.acme_admin, world.globex, "Sneaky")).status_code == 404
    # Nothing changed, and every refusal was audited.
    assert (await world.globex_admin.get(f"/api/password-policies/{pid}")).json() == globex_policy
    failures = [r for r in await factory.audit() if r.result is AuditResult.FAILURE]
    assert {r.action for r in failures} >= {
        "password_policy.update",
        "password_policy.delete",
        "password_policy.create",
    }


async def test_cannot_assign_another_tenants_policy(world: World, factory: Factory) -> None:
    globex_policy = (await _create(world.globex_admin, world.globex, "Globex only")).json()
    alice = await factory.user("alice", tenant=world.acme)
    for client in (world.acme_admin, world.root):
        response = await client.put(
            f"/api/users/{alice.id}/password-policy", json={"policy_id": globex_policy["id"]}
        )
        assert response.status_code == 422
        assert response.json()["detail"] == "policy_not_available"
    # Same answer as for a policy that does not exist.
    missing = await world.root.put(
        f"/api/users/{alice.id}/password-policy",
        json={"policy_id": "01900000-0000-7000-8000-000000000000"},
    )
    assert missing.json()["detail"] == "policy_not_available"
    assert (await factory.reload(alice)).password_policy_id is None


async def test_database_rejects_cross_tenant_assignment(world: World, factory: Factory) -> None:
    globex_policy = await factory.policy("Globex only", tenant=world.globex)
    alice = await factory.user("alice", tenant=world.acme)
    root = await factory.by_username("root")
    for user in (alice, root):
        async with factory.sessionmaker() as db:
            with pytest.raises((IntegrityError, DBAPIError)):
                await db.execute(
                    update(User)
                    .where(User.id == user.id)
                    .values(password_policy_id=globex_policy.id)
                )
    # A policy never moves between tenants.
    async with factory.sessionmaker() as db:
        with pytest.raises((IntegrityError, DBAPIError)):
            await db.execute(
                update(type(globex_policy))
                .where(type(globex_policy).id == globex_policy.id)
                .values(tenant_id=world.acme.id)
            )


async def test_tenant_admin_cannot_change_system_policies(world: World, factory: Factory) -> None:
    default = await factory.system_default()
    response = await world.acme_admin.patch(
        f"/api/password-policies/{default.id}", json={"min_length": 8}
    )
    assert response.status_code == 403
    assert (
        await world.acme_admin.delete(f"/api/password-policies/{default.id}")
    ).status_code == 403
    assert (await _create(world.acme_admin, None, "Platform")).status_code == 403
    # Still readable: tenant administrators assign system policies to their accounts.
    assert (await world.acme_admin.get(f"/api/password-policies/{default.id}")).status_code == 200
    (row,) = await factory.audit("password_policy.update")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "forbidden")


@pytest.mark.parametrize(
    ("rules", "fields"),
    [
        ({"min_length": 10}, ["min_length"]),
        ({"max_age_days": 0}, ["max_age_days"]),
        ({"max_age_days": 365, "expiry_reminder_days": 7}, ["max_age_days"]),
        ({"history_count": 1}, ["history_count"]),
        ({"lockout_max_failures": 10}, ["lockout_max_failures"]),
        ({"lockout_minutes": 5}, ["lockout_minutes"]),
        ({"check_common_passwords": False}, ["check_common_passwords"]),
        ({"min_length": 8, "lockout_minutes": 1}, ["min_length", "lockout_minutes"]),
    ],
)
async def test_tenant_admin_floor(
    world: World, factory: Factory, rules: dict[str, Any], fields: list[str]
) -> None:
    await factory.set_system_default_rules(max_age_days=180, history_count=3)
    base = {"max_age_days": 90, "expiry_reminder_days": 7, "history_count": 3}
    response = await _create(world.acme_admin, world.acme, "Loose", **{**base, **rules})
    assert response.status_code == 422, response.text
    assert response.json()["detail"] == {"code": "policy_below_system_default", "fields": fields}
    (row,) = await factory.audit("password_policy.create")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "policy_below_system_default")

    # The same rules in an update are refused too.
    ok = await _create(world.acme_admin, world.acme, "Fine", **base)
    assert ok.status_code == 201, ok.text
    patched = await world.acme_admin.patch(
        f"/api/password-policies/{ok.json()['id']}", json={**base, **rules}
    )
    assert patched.status_code == 422
    assert patched.json()["detail"]["fields"] == fields

    # A system administrator is not held to the floor.
    assert (
        await _create(world.root, world.acme, "Root loose", **{**base, **rules})
    ).status_code == 201


async def test_tenant_admin_cannot_assign_looser_system_policy(
    world: World, factory: Factory
) -> None:
    legacy = await factory.policy("Legacy", min_length=8, check_common_passwords=False)
    alice = await factory.user("alice", tenant=world.acme)
    response = await world.acme_admin.put(
        f"/api/users/{alice.id}/password-policy", json={"policy_id": str(legacy.id)}
    )
    assert response.status_code == 422
    assert response.json()["detail"] == {
        "code": "policy_below_system_default",
        "fields": ["min_length", "check_common_passwords"],
    }
    ok = await world.root.put(
        f"/api/users/{alice.id}/password-policy", json={"policy_id": str(legacy.id)}
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["source"] == "user"


async def test_looser_flag_after_system_default_is_tightened(
    world: World, factory: Factory
) -> None:
    policy = (await _create(world.acme_admin, world.acme, "Was fine")).json()
    assert policy["looser_than_system_default"] == []
    await factory.set_system_default_rules(min_length=16, history_count=2)
    fresh = (await world.acme_admin.get(f"/api/password-policies/{policy['id']}")).json()
    assert fresh["looser_than_system_default"] == ["min_length", "history_count"]


@pytest.mark.parametrize(
    ("rules", "code"),
    [
        (
            {"min_length": 8, "min_upper": 3, "min_lower": 3, "min_digit": 3},
            "class_minimums_exceed_length",
        ),
        ({"max_age_days": 30, "expiry_reminder_days": 30}, "reminder_not_before_expiry"),
    ],
)
async def test_inconsistent_rules(world: World, rules: dict[str, Any], code: str) -> None:
    response = await _create(world.root, world.acme, "Odd", **rules)
    assert response.status_code == 422
    assert response.json()["detail"] == code


async def test_out_of_range_rules_rejected(world: World) -> None:
    for rules in (
        {"min_length": 7},
        {"min_length": 129},
        {"history_count": 25},
        {"lockout_minutes": 0},
    ):
        assert (await _create(world.root, None, "Bad", **rules)).status_code == 422


async def test_default_switching_and_system_default_protection(
    world: World, factory: Factory
) -> None:
    system = await factory.system_default()
    first = (await _create(world.acme_admin, world.acme, "First", is_default=True)).json()
    second = (await _create(world.acme_admin, world.acme, "Second")).json()
    made = await world.acme_admin.patch(
        f"/api/password-policies/{second['id']}", json={"is_default": True}
    )
    assert made.json()["is_default"] is True
    assert (await world.acme_admin.get(f"/api/password-policies/{first['id']}")).json()[
        "is_default"
    ] is False
    # A tenant may drop its default (back to the system default)...
    dropped = await world.acme_admin.patch(
        f"/api/password-policies/{second['id']}", json={"is_default": False}
    )
    assert dropped.json()["is_default"] is False
    # ...but the system default can only be replaced, never removed.
    refused = await world.root.patch(
        f"/api/password-policies/{system.id}", json={"is_default": False}
    )
    assert refused.status_code == 409
    assert refused.json()["detail"] == "system_default_required"
    deleted = await world.root.delete(f"/api/password-policies/{system.id}")
    assert deleted.json()["detail"] == "policy_is_system_default"

    other = (await _create(world.root, None, "Other system")).json()
    switched = await world.root.patch(
        f"/api/password-policies/{other['id']}", json={"is_default": True}
    )
    assert switched.json()["is_default"] is True
    old = (await world.root.get(f"/api/password-policies/{system.id}")).json()
    assert old["is_default"] is False


async def test_policy_in_use_cannot_be_deleted(world: World, factory: Factory) -> None:
    policy = await factory.policy("Assigned", tenant=world.acme)
    await factory.user("alice", tenant=world.acme, password_policy=policy)
    response = await world.acme_admin.delete(f"/api/password-policies/{policy.id}")
    assert response.status_code == 409
    assert response.json()["detail"] == "policy_in_use"
    listed = (await world.acme_admin.get("/api/password-policies")).json()
    assert next(p for p in listed if p["id"] == str(policy.id))["user_count"] == 1


async def test_duplicate_name_within_level(world: World) -> None:
    assert (await _create(world.acme_admin, world.acme, "Same")).status_code == 201
    dup = await _create(world.acme_admin, world.acme, "Same")
    assert (dup.status_code, dup.json()["detail"]) == (409, "policy_name_taken")
    # The same name in another tenant is fine.
    assert (await _create(world.globex_admin, world.globex, "Same")).status_code == 201


async def test_require_password_change_marks_governed_local_accounts(
    world: World, factory: Factory
) -> None:
    default = (await _create(world.acme_admin, world.acme, "Acme default", is_default=True)).json()
    inherits = await factory.user("inherits", tenant=world.acme)
    explicit_other = await factory.user(
        "explicit", tenant=world.acme, password_policy=await factory.system_default()
    )
    sso = await factory.user("sso", tenant=world.acme, sso_only=True)
    outsider = await factory.user("outsider", tenant=world.globex)
    response = await world.acme_admin.patch(
        f"/api/password-policies/{default['id']}",
        json={"min_length": 15, "require_password_change": True},
    )
    assert response.status_code == 200, response.text
    assert (await factory.reload(inherits)).must_change_password is True
    assert (await factory.reload(explicit_other)).must_change_password is False
    assert (await factory.reload(sso)).must_change_password is False
    assert (await factory.reload(outsider)).must_change_password is False
    # The tenant administrator inherits the default too.
    assert (await factory.by_username("acme-admin")).must_change_password is True
    (row,) = await factory.audit("password_policy.update")
    assert row.details["accounts_marked"] == 2


async def test_requires_permission(make_client: ClientFactory, factory: Factory) -> None:
    tenant = await factory.tenant("Acme")
    await factory.user("op", tenant=tenant, roles=[(Role.OPERATOR, None)])
    client = make_client()
    await login(client, "op")
    assert (await client.get("/api/password-policies")).status_code == 403
    assert (await _create(client, tenant, "Nope")).status_code == 403


async def test_deleting_a_tenant_with_policies(world: World, factory: Factory) -> None:
    """Tenant policies cascade with the tenant; an account still blocks deletion as before."""
    empty = await factory.tenant("Empty")
    await factory.policy("Empty default", tenant=empty, is_default=True)
    await factory.policy("Empty other", tenant=empty)
    response = await world.root.delete(f"/api/tenants/{empty.id}")
    assert response.status_code == 204, response.text
    listed = (await world.root.get("/api/password-policies")).json()
    assert all(p["tenant_id"] != str(empty.id) for p in listed)

    busy = await factory.tenant("Busy")
    policy = await factory.policy("Busy policy", tenant=busy)
    await factory.user("busy-user", tenant=busy, password_policy=policy)
    refused = await world.root.delete(f"/api/tenants/{busy.id}")
    assert refused.status_code == 409
    assert refused.json()["detail"] == "tenant_not_empty"


# --- switches, description -------------------------------------------------------------------


@pytest.mark.parametrize("switch", ["check_username", "require_totp", "check_common_passwords"])
async def test_switches_on_in_the_system_default_cannot_be_turned_off(
    world: World, factory: Factory, switch: str
) -> None:
    await factory.set_system_default_rules(require_totp=True)
    response = await _create(
        world.acme_admin, world.acme, "Off", **{"require_totp": True, switch: False}
    )
    assert response.status_code == 422, response.text
    assert response.json()["detail"] == {"code": "policy_below_system_default", "fields": [switch]}
    ok = (await _create(world.acme_admin, world.acme, "On", require_totp=True)).json()
    assert (ok["check_username"], ok["require_totp"]) == (True, True)
    patched = await world.acme_admin.patch(
        f"/api/password-policies/{ok['id']}", json={switch: False}
    )
    assert patched.status_code == 422
    assert patched.json()["detail"]["fields"] == [switch]


async def test_switches_default_and_round_trip(world: World, factory: Factory) -> None:
    created = await _create(world.acme_admin, world.acme, "Defaults")
    body = created.json()
    assert (body["check_username"], body["require_totp"]) == (True, False)
    patched = await world.acme_admin.patch(
        f"/api/password-policies/{body['id']}", json={"require_totp": True}
    )
    assert patched.json()["require_totp"] is True
    # Once the system default no longer checks usernames, a tenant may switch it off too...
    await factory.set_system_default_rules(check_username=False)
    off = await world.acme_admin.patch(
        f"/api/password-policies/{body['id']}", json={"check_username": False}
    )
    assert off.status_code == 200, off.text
    assert off.json()["check_username"] is False
    assert off.json()["looser_than_system_default"] == []
    # ...and when the system default turns it back on, the tenant policy is flagged.
    await factory.set_system_default_rules(check_username=True)
    fresh = (await world.acme_admin.get(f"/api/password-policies/{body['id']}")).json()
    assert fresh["looser_than_system_default"] == ["check_username"]


async def test_description(world: World) -> None:
    created = await _create(world.acme_admin, world.acme, "Described", description="  For ops  ")
    assert created.json()["description"] == "For ops"
    policy_id = created.json()["id"]
    unchanged = await world.acme_admin.patch(
        f"/api/password-policies/{policy_id}", json={"min_length": 15}
    )
    assert unchanged.json()["description"] == "For ops"
    cleared = await world.acme_admin.patch(
        f"/api/password-policies/{policy_id}", json={"description": ""}
    )
    assert cleared.json()["description"] is None
    too_long = await _create(world.acme_admin, world.acme, "Long", description="x" * 1001)
    assert too_long.status_code == 422


# --- copy --------------------------------------------------------------------------------------


async def _copy(client: AsyncClient, policy_id: object, **body: Any) -> Any:
    return await client.post(f"/api/password-policies/{policy_id}/copy", json=body or None)


async def test_tenant_admin_copies_a_system_policy_into_own_tenant(
    world: World, factory: Factory
) -> None:
    system = await factory.system_default()
    copied = await _copy(world.acme_admin, system.id)
    assert copied.status_code == 201, copied.text
    body = copied.json()
    assert body["name"] == "predefined-pwd-rule (複本)"
    assert body["tenant_id"] == str(world.acme.id)
    assert body["is_default"] is False
    assert body["description"] == "依據 NIST SP 800-63B"
    assert body["min_length"] == system.min_length
    # A second copy gets the next free name.
    again = (await _copy(world.acme_admin, system.id)).json()
    assert again["name"] == "predefined-pwd-rule (複本 2)"
    # Copying the copy within the tenant.
    nested = (await _copy(world.acme_admin, body["id"])).json()
    assert (nested["name"], nested["tenant_id"]) == (
        "predefined-pwd-rule (複本) (複本)",
        str(world.acme.id),
    )

    rows = await factory.audit("password_policy.create")
    assert [r.result for r in rows] == [AuditResult.SUCCESS] * 3
    assert rows[0].details["copied_from"] == str(system.id)
    assert rows[0].tenant_id == world.acme.id
    assert rows[0].object_id == body["id"]


async def test_system_admin_copies_within_the_source_level(world: World, factory: Factory) -> None:
    system = await factory.system_default()
    copied = (await _copy(world.root, system.id)).json()
    assert copied["tenant_id"] is None
    tenant_policy = await factory.policy("Acme strict", tenant=world.acme, min_length=16)
    into_acme = (await _copy(world.root, tenant_policy.id)).json()
    assert into_acme["tenant_id"] == str(world.acme.id)
    into_globex = (await _copy(world.root, tenant_policy.id, tenant_id=str(world.globex.id))).json()
    assert (into_globex["tenant_id"], into_globex["min_length"]) == (str(world.globex.id), 16)


async def test_copy_into_a_tenant_is_held_to_the_floor(world: World, factory: Factory) -> None:
    legacy = await factory.policy("Legacy", min_length=8, check_common_passwords=False)
    response = await _copy(world.acme_admin, legacy.id)
    assert response.status_code == 422
    assert response.json()["detail"] == {
        "code": "policy_below_system_default",
        "fields": ["min_length", "check_common_passwords"],
    }
    (row,) = await factory.audit("password_policy.create")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "policy_below_system_default")
    assert row.details["copied_from"] == str(legacy.id)
    # The system administrator is not held to it.
    assert (await _copy(world.root, legacy.id, tenant_id=str(world.acme.id))).status_code == 201


async def test_copy_across_tenants_is_refused(world: World, factory: Factory) -> None:
    globex_policy = await factory.policy("Globex only", tenant=world.globex)
    # Another tenant's policy is invisible...
    assert (await _copy(world.acme_admin, globex_policy.id)).status_code == 404
    # ...and a tenant administrator cannot copy into another tenant or the system level.
    system = await factory.system_default()
    assert (
        await _copy(world.acme_admin, system.id, tenant_id=str(world.globex.id))
    ).status_code == 404
    acme_policy = await factory.policy("Acme only", tenant=world.acme)
    assert (
        await _copy(world.acme_admin, acme_policy.id, tenant_id=str(world.globex.id))
    ).status_code == 404
    listed = (await world.globex_admin.get("/api/password-policies")).json()
    assert {p["name"] for p in listed} == {"predefined-pwd-rule", "Globex only"}


async def test_tenant_admin_sets_and_drops_own_default_only(world: World, factory: Factory) -> None:
    acme_policy = await factory.policy("Acme one", tenant=world.acme)
    globex_policy = await factory.policy("Globex one", tenant=world.globex)
    system_other = await factory.policy("System other")
    made = await world.acme_admin.patch(
        f"/api/password-policies/{acme_policy.id}", json={"is_default": True}
    )
    assert made.json()["is_default"] is True
    assert (
        await world.acme_admin.patch(
            f"/api/password-policies/{globex_policy.id}", json={"is_default": True}
        )
    ).status_code == 404
    assert (
        await world.acme_admin.patch(
            f"/api/password-policies/{system_other.id}", json={"is_default": True}
        )
    ).status_code == 403
    dropped = await world.acme_admin.patch(
        f"/api/password-policies/{acme_policy.id}", json={"is_default": False}
    )
    assert dropped.json()["is_default"] is False
