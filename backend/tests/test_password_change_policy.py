"""Which policy applies to an account, and enforcement when passwords are set."""

import itertools

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from app.models import AuditResult, PasswordHistory, Role, Tenant
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _change(client: AsyncClient, new: str, current: str = PASSWORD) -> tuple[int, object]:
    response = await client.post(
        "/api/me/password", json={"current_password": current, "new_password": new}
    )
    return response.status_code, response.json() if response.content else None


async def _logged_in(
    make_client: ClientFactory, username: str, password: str = PASSWORD
) -> AsyncClient:
    client = make_client()
    await login(client, username, password)
    return client


async def test_resolution_order(root: AsyncClient, factory: Factory, acme: Tenant) -> None:
    alice = await factory.user("alice", tenant=acme)
    url = f"/api/users/{alice.id}/password-policy"
    system = await factory.system_default()
    got = (await root.get(url)).json()
    assert (got["source"], got["policy"]["id"]) == ("system_default", str(system.id))

    tenant_default = await factory.policy("Acme default", tenant=acme, is_default=True)
    got = (await root.get(url)).json()
    assert (got["source"], got["policy"]["id"]) == ("tenant_default", str(tenant_default.id))

    mine = await factory.policy("Alice only", tenant=acme, min_length=20)
    assigned = await root.put(url, json={"policy_id": str(mine.id)})
    assert assigned.status_code == 200, assigned.text
    assert (assigned.json()["source"], assigned.json()["rules"]["min_length"]) == ("user", 20)

    back = await root.put(url, json={"policy_id": None})
    assert back.json()["source"] == "tenant_default"
    rows = await factory.audit("user.password_policy_assign")
    assert [r.details["new"] for r in rows] == [str(mine.id), None]
    assert all(r.result is AuditResult.SUCCESS and r.tenant_id == acme.id for r in rows)


async def test_platform_accounts_use_system_policies(root: AsyncClient, factory: Factory) -> None:
    me = (await root.get("/api/me/password-policy")).json()
    assert me["applies"] is True
    assert me["source"] == "system_default"


async def test_own_change_follows_the_effective_policy(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    strict = await factory.policy(
        "Strict", tenant=acme, is_default=True, min_length=16, min_digit=2, min_symbol=1
    )
    await factory.user("alice", tenant=acme)
    alice = await _logged_in(make_client, "alice")
    status, body = await _change(alice, "short1!")
    assert status == 422
    assert body == {
        "detail": {
            "code": "password_policy_violation",
            "violations": ["too_short", "needs_digit"],
        }
    }
    status, body = await _change(alice, "long enough passphrase")
    assert body == {
        "detail": {
            "code": "password_policy_violation",
            "violations": ["needs_digit", "needs_symbol"],
        }
    }
    status, body = await _change(alice, "alice-is-my-name 42!")
    assert body == {
        "detail": {"code": "password_policy_violation", "violations": ["contains_username"]}
    }
    assert (await _change(alice, "a fine passphrase 42!"))[0] == 204

    rows = await factory.audit("user.password_change")
    assert [r.result for r in rows] == [AuditResult.FAILURE] * 3 + [AuditResult.SUCCESS]
    assert rows[0].reason == "password_policy_violation"
    assert rows[0].details == {
        "policy_id": str(strict.id),
        "violations": ["too_short", "needs_digit"],
    }
    for row in rows:
        assert "short1!" not in str(row.details)
        assert "fine passphrase" not in str(row.details)


async def test_history_blocks_recent_passwords_and_is_pruned(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("History", tenant=acme, is_default=True, history_count=2)
    user = await factory.user("alice", tenant=acme)
    passwords = [PASSWORD, "second passphrase", "third passphrase", "fourth passphrase"]
    for old, new in itertools.pairwise(passwords):
        client = await _logged_in(make_client, "alice", old)
        assert (await _change(client, new, old))[0] == 204
    client = await _logged_in(make_client, "alice", passwords[-1])
    # The two most recent (the current one included) are refused...
    status, body = await _change(client, "third passphrase", passwords[-1])
    assert status == 422
    assert body == {
        "detail": {"code": "password_policy_violation", "violations": ["password_reused"]}
    }
    # ...older ones are allowed again.
    assert (await _change(client, "second passphrase", passwords[-1]))[0] == 204
    # Only as many hashes as the policy needs are kept.
    async with factory.sessionmaker() as db:
        count = await db.scalar(
            select(func.count())
            .select_from(PasswordHistory)
            .where(PasswordHistory.user_id == user.id)
        )
    assert count == 2


async def test_admin_reset_follows_the_target_policy(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    strict = await factory.policy("Strict", tenant=acme, min_length=20)
    bob = await factory.user("bob", tenant=acme, password_policy=strict)
    response = await root.post(
        f"/api/users/{bob.id}/password", json={"new_password": "only 16 chars!!"}
    )
    assert response.status_code == 422
    assert response.json()["detail"]["violations"] == ["too_short"]
    (row,) = await factory.audit("user.password_reset")
    assert row.result is AuditResult.FAILURE
    assert row.details["violations"] == ["too_short"]
    ok = await root.post(
        f"/api/users/{bob.id}/password", json={"new_password": "twenty characters ok!"}
    )
    assert ok.status_code == 200, ok.text


@pytest.mark.parametrize("require", [True, False])
async def test_admin_reset_require_change_flag_and_revokes_sessions(
    root: AsyncClient, make_client: ClientFactory, factory: Factory, acme: Tenant, require: bool
) -> None:
    bob = await factory.user("bob", tenant=acme, roles=[(Role.READONLY, None)])
    bob_client = await _logged_in(make_client, "bob")
    body: dict[str, object] = {"new_password": "brand new passphrase"}
    if not require:
        body["require_password_change"] = False
    response = await root.post(f"/api/users/{bob.id}/password", json=body)
    assert response.status_code == 200, response.text
    assert (await factory.reload(bob)).must_change_password is require
    assert (await bob_client.get("/api/me")).status_code == 401
    (row,) = await factory.audit("user.password_reset")
    assert row.details["generated"] is False
    assert row.details["require_change"] is require
    assert "brand new passphrase" not in str(row.details)


async def test_reset_request_needs_exactly_one_source(root: AsyncClient, factory: Factory) -> None:
    bob = await factory.user("bob")
    for body in ({}, {"new_password": "brand new passphrase", "generate": True}):
        response = await root.post(f"/api/users/{bob.id}/password", json=body)
        assert response.status_code == 422


async def test_create_user_follows_the_policy(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("Acme default", tenant=acme, is_default=True, min_length=18)
    body = {"username": "carol", "password": "seventeen chars!!", "tenant_id": str(acme.id)}
    response = await root.post("/api/users", json=body)
    assert response.status_code == 422
    assert response.json()["detail"]["violations"] == ["too_short"]
    (row,) = await factory.audit("user.create")
    assert row.result is AuditResult.FAILURE
    assert "seventeen" not in str(row.details)

    # An explicitly chosen policy applies instead of the tenant default.
    relaxed = await factory.policy("Relaxed", tenant=acme, min_length=12)
    response = await root.post("/api/users", json={**body, "password_policy_id": str(relaxed.id)})
    assert response.status_code == 201, response.text
    assert response.json()["password_policy_id"] == str(relaxed.id)
    assert response.json()["must_change_password"] is True


async def test_sso_only_accounts_are_not_subject(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    sso = await factory.user("sso", tenant=acme, sso_only=True)
    described = (await root.get(f"/api/users/{sso.id}/password-policy")).json()
    assert described == {
        "applies": False,
        "policy": None,
        "source": None,
        "rules": None,
        "password_changed_at": None,
        "password_expires_at": None,
        "password_expiry_reminder": False,
    }
