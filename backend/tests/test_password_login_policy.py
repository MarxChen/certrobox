"""Password policy at login: lockout, expiry and reminders, and the compliance check."""

import logging
from datetime import timedelta

import pytest
from httpx import AsyncClient, Response

from app.auth.sessions import utcnow
from app.models import AuditResult, Role, Tenant, User
from app.services.passwords import lockout_rules
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, arm_csrf, login

WRONG = "wrong password!!"


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


async def _login(client: AsyncClient, username: str, password: str = PASSWORD) -> Response:
    return await client.post("/api/auth/login", json={"username": username, "password": password})


async def _restriction(make_client: ClientFactory, username: str) -> object:
    client = make_client()
    await login(client, username)
    return (await client.get("/api/me")).json()["restriction"]


# --- lockout -----------------------------------------------------------------------------


async def test_lockout_follows_the_effective_policy(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    policy = await factory.policy("Tight", tenant=acme, lockout_max_failures=2, lockout_minutes=30)
    user = await factory.user("alice", tenant=acme, password_policy=policy)
    client = make_client()
    for _ in range(2):
        assert (await _login(client, "alice", WRONG)).status_code == 401
    (locked,) = await factory.audit("account.locked")
    assert locked.details == {"provider": "local", "max_failures": 2, "minutes": 30}
    fresh = await factory.reload(user)
    assert fresh.locked_until is not None
    assert timedelta(minutes=29) < fresh.locked_until - utcnow() <= timedelta(minutes=30)
    assert (await _login(client, "alice")).status_code == 401


async def test_lockout_uses_tenant_default_then_system_default(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.set_system_default_rules(lockout_max_failures=3)
    await factory.user("platform")
    client = make_client()
    for _ in range(3):
        await _login(client, "platform", WRONG)
    assert len(await factory.audit("account.locked")) == 1

    await factory.policy("Acme default", tenant=acme, is_default=True, lockout_max_failures=2)
    await factory.user("alice", tenant=acme)
    for _ in range(2):
        await _login(client, "alice", WRONG)
    assert len(await factory.audit("account.locked")) == 2


async def test_tenant_lockout_never_looser_than_system_default(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    # Saved while the system default allowed 10; the system default is tightened afterwards.
    await factory.set_system_default_rules(lockout_max_failures=10, lockout_minutes=5)
    await factory.policy(
        "Acme default", tenant=acme, is_default=True, lockout_max_failures=8, lockout_minutes=5
    )
    await factory.set_system_default_rules(lockout_max_failures=3, lockout_minutes=20)
    await factory.user("alice", tenant=acme)
    client = make_client()
    for _ in range(3):
        await _login(client, "alice", WRONG)
    (locked,) = await factory.audit("account.locked")
    assert locked.details["max_failures"] == 3
    assert locked.details["minutes"] == 20


async def test_sso_only_accounts_lock_by_the_system_default(factory: Factory) -> None:
    await factory.set_system_default_rules(lockout_max_failures=4)
    tenant = await factory.tenant("SSO")
    await factory.policy("Tenant default", tenant=tenant, is_default=True, lockout_max_failures=2)
    sso = await factory.user("sso", tenant=tenant, sso_only=True)
    async with factory.sessionmaker() as db:
        user = await db.get(User, sso.id)
        assert user is not None
        assert (await lockout_rules(db, user)).lockout_max_failures == 4


# --- expiry ------------------------------------------------------------------------------


async def test_expired_password_restricts_the_session_and_is_audited_once(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("Expiring", tenant=acme, is_default=True, max_age_days=30)
    user = await factory.user("alice", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.set_user(user, password_changed_at=utcnow() - timedelta(days=31))
    assert await _restriction(make_client, "alice") == "password_change_required"
    assert await _restriction(make_client, "alice") == "password_change_required"
    (row,) = await factory.audit("password.expired")
    assert row.result is AuditResult.SUCCESS
    assert row.details["max_age_days"] == 30
    assert "changed_at" in row.details

    # Changing the password lifts the restriction.
    client = make_client()
    await login(client, "alice")
    response = await client.post(
        "/api/me/password",
        json={"current_password": PASSWORD, "new_password": "a fresh passphrase"},
    )
    assert response.status_code == 204
    assert (await _restriction_with(make_client, "alice", "a fresh passphrase")) is None


async def _restriction_with(make_client: ClientFactory, username: str, password: str) -> object:
    client = make_client()
    await login(client, username, password)
    return (await client.get("/api/me")).json()["restriction"]


async def test_reminder_window_and_no_expiry(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy(
        "Expiring", tenant=acme, is_default=True, max_age_days=30, expiry_reminder_days=7
    )
    user = await factory.user("alice", tenant=acme, roles=[(Role.READONLY, None)])
    client = make_client()
    await login(client, "alice")
    me = (await client.get("/api/me")).json()
    assert me["password_expiry_reminder"] is False
    assert me["password_expires_at"] is not None

    await factory.set_user(user, password_changed_at=utcnow() - timedelta(days=25))
    me = (await client.get("/api/me")).json()
    assert me["password_expiry_reminder"] is True
    assert me["restriction"] is None  # a reminder does not restrict

    platform = await factory.user("platform")
    await factory.set_user(platform, password_changed_at=utcnow() - timedelta(days=3650))
    other = make_client()
    await login(other, "platform")
    me = (await other.get("/api/me")).json()
    assert (me["password_expires_at"], me["password_expiry_reminder"]) == (None, False)
    assert me["restriction"] is None


async def test_tightened_system_default_expires_tenant_passwords(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("Acme default", tenant=acme, is_default=True)  # never expires
    user = await factory.user("alice", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.set_user(user, password_changed_at=utcnow() - timedelta(days=100))
    assert await _restriction(make_client, "alice") is None
    await factory.set_system_default_rules(max_age_days=90)
    assert await _restriction(make_client, "alice") == "password_change_required"


# --- compliance --------------------------------------------------------------------------


async def test_noncompliant_password_after_tightening_must_be_changed(
    make_client: ClientFactory,
    factory: Factory,
    acme: Tenant,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    weak = "correct horse battery"  # 21 characters, letters and spaces only
    strong = "Correct horse battery 42!"
    await factory.user("weak", tenant=acme, roles=[(Role.READONLY, None)], password=weak)
    await factory.user("strong", tenant=acme, roles=[(Role.READONLY, None)], password=strong)
    assert await _restriction_with(make_client, "weak", weak) is None

    await factory.set_system_default_rules(min_length=14, min_digit=1, min_symbol=1)
    assert await _restriction_with(make_client, "weak", weak) == "password_change_required"
    assert await _restriction_with(make_client, "strong", strong) is None

    (row,) = await factory.audit("password.noncompliant")
    assert row.result is AuditResult.SUCCESS
    assert row.object_id == str((await factory.by_username("weak")).id)
    assert row.details == {"violations": ["needs_digit", "needs_symbol"]}

    # Logging in again before changing it does not write a second record.
    assert await _restriction_with(make_client, "weak", weak) == "password_change_required"
    assert len(await factory.audit("password.noncompliant")) == 1

    # The plaintext appears in no audit record and no log line.
    for audit_row in await factory.audit():
        assert weak not in str(audit_row.details)
        assert strong not in str(audit_row.details)
        assert weak not in (audit_row.reason or "")
    assert weak not in caplog.text
    assert strong not in caplog.text

    # After a compliant change the account logs in normally; a later violation is new again.
    client = make_client()
    await login(client, "weak", weak)
    response = await client.post(
        "/api/me/password", json={"current_password": weak, "new_password": "Now compliant 7!"}
    )
    assert response.status_code == 204
    assert await _restriction_with(make_client, "weak", "Now compliant 7!") is None
    await factory.set_system_default_rules(min_length=20)
    assert (
        await _restriction_with(make_client, "weak", "Now compliant 7!")
        == "password_change_required"
    )
    rows = await factory.audit("password.noncompliant")
    assert [r.details for r in rows] == [
        {"violations": ["needs_digit", "needs_symbol"]},
        {"violations": ["too_short"]},
    ]


async def test_noncompliance_carries_over_the_totp_step(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    user = await factory.user(
        "alice", tenant=acme, roles=[(Role.READONLY, None)], totp_enabled=True
    )
    await factory.set_system_default_rules(min_upper=1)
    client = make_client()
    first = await _login(client, "alice")
    assert first.json()["status"] == "totp_required"
    # Nothing is applied before the second factor succeeds.
    assert (await factory.reload(user)).must_change_password is False
    assert await factory.audit("password.noncompliant") == []
    second = await client.post(
        "/api/auth/login/totp",
        json={"challenge_token": first.json()["challenge_token"], "code": factory.totp_code(user)},
    )
    assert second.status_code == 200
    arm_csrf(client)
    assert (await client.get("/api/me")).json()["restriction"] == "password_change_required"
    (row,) = await factory.audit("password.noncompliant")
    assert row.details == {"violations": ["needs_upper"]}


async def test_failed_logins_are_not_checked_for_compliance(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    user = await factory.user("alice", tenant=acme)
    await factory.set_system_default_rules(min_upper=1)
    assert (await _login(make_client(), "alice", "wrongpassword")).status_code == 401
    assert (await factory.reload(user)).must_change_password is False
    assert await factory.audit("password.noncompliant") == []
