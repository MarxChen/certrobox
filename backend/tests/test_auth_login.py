"""Local login, lockout, TOTP second step, CSRF, logout and re-authentication."""

from datetime import UTC, datetime, timedelta

import pyotp
from fastapi import FastAPI
from httpx import AsyncClient, Response
from sqlalchemy import update

from app.auth.cookies import CSRF_HEADER
from app.models import AuditResult, LoginChallenge, Role, User
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login


async def _password_step(
    client: AsyncClient, username: str = "alice", password: str = PASSWORD
) -> Response:
    return await client.post("/api/auth/login", json={"username": username, "password": password})


async def test_login_sets_hardened_cookies_and_audits(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user(
        "alice", roles=[(Role.READONLY, None)], tenant=await factory.tenant("T")
    )
    client = make_client()
    response = await _password_step(client)
    assert response.status_code == 200
    # `redirect` is only filled in for SSO completions.
    assert response.json() == {"status": "ok", "challenge_token": None, "redirect": None}

    cookies = response.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("crx_session="))
    csrf = next(c for c in cookies if c.startswith("crx_csrf="))
    for part in ("HttpOnly", "Secure", "SameSite=strict", "Path=/api"):
        assert part in session
    assert "HttpOnly" not in csrf
    assert "Secure" in csrf

    (row,) = await factory.audit("auth.login")
    assert row.result is AuditResult.SUCCESS
    assert row.actor_user_id == user.id
    assert row.tenant_id == user.tenant_id
    assert response.headers["x-trace-id"] == row.trace_id


async def test_unknown_user_and_wrong_password_look_identical(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice")
    unknown = await _password_step(make_client(), "nobody")
    wrong = await _password_step(make_client(), "alice", "wrong password!!")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()
    reasons = [r.reason for r in await factory.audit("auth.login")]
    assert reasons == ["unknown_user", "invalid_password"]


async def test_username_is_case_insensitive(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("Alice")
    assert (await _password_step(make_client(), "aLiCe")).status_code == 200


async def test_lockout_after_repeated_wrong_passwords(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice")
    client = make_client()
    for _ in range(5):
        assert (await _password_step(client, password="wrong password!!")).status_code == 401
    (locked,) = await factory.audit("account.locked")
    assert locked.object_id == str(user.id)
    # Even the right password is refused while locked, with the same generic answer.
    response = await _password_step(client)
    assert response.status_code == 401
    assert response.json() == {"detail": "login_failed"}
    assert (await factory.audit("auth.login"))[-1].reason == "account_locked"


async def test_lock_expires(make_client: ClientFactory, factory: Factory) -> None:
    user = await factory.user("alice")
    async with factory.sessionmaker() as db:
        await db.execute(
            update(User)
            .where(User.id == user.id)
            .values(locked_until=datetime.now(UTC) - timedelta(seconds=1))
        )
        await db.commit()
    assert (await _password_step(make_client())).status_code == 200


async def test_disabled_account_cannot_log_in(make_client: ClientFactory, factory: Factory) -> None:
    user = await factory.user("alice")
    async with factory.sessionmaker() as db:
        await db.execute(update(User).where(User.id == user.id).values(is_active=False))
        await db.commit()
    assert (await _password_step(make_client())).status_code == 401
    assert (await factory.audit("auth.login"))[-1].reason == "account_disabled"


async def test_totp_two_step_login(make_client: ClientFactory, factory: Factory) -> None:
    user = await factory.user("alice", totp_enabled=True)
    client = make_client()
    first = await _password_step(client)
    assert first.status_code == 200
    body = first.json()
    assert body["status"] == "totp_required"
    assert "set-cookie" not in first.headers  # no session before the second factor
    assert (await client.get("/api/me")).status_code == 401

    second = await client.post(
        "/api/auth/login/totp",
        json={"challenge_token": body["challenge_token"], "code": factory.totp_code(user)},
    )
    assert second.status_code == 200
    assert second.json()["status"] == "ok"
    assert (await client.get("/api/me")).json()["username"] == "alice"
    actions = [(r.action, r.result) for r in await factory.audit()]
    assert actions == [
        ("auth.login.primary", AuditResult.SUCCESS),
        ("auth.login", AuditResult.SUCCESS),
    ]


async def test_totp_wrong_code_and_replay(make_client: ClientFactory, factory: Factory) -> None:
    user = await factory.user("alice", totp_enabled=True)
    client = make_client()
    token = (await _password_step(client)).json()["challenge_token"]
    wrong = await client.post(
        "/api/auth/login/totp", json={"challenge_token": token, "code": "000000"}
    )
    assert wrong.status_code == 401
    assert (await factory.audit("auth.login"))[-1].reason == "invalid_totp"
    assert (await factory.reload(user)).failed_login_count == 1

    code = factory.totp_code(user)
    ok = await client.post("/api/auth/login/totp", json={"challenge_token": token, "code": code})
    assert ok.status_code == 200

    # The same code cannot be used again, even with a fresh challenge.
    other = make_client()
    token2 = (await _password_step(other)).json()["challenge_token"]
    replay = await other.post(
        "/api/auth/login/totp", json={"challenge_token": token2, "code": code}
    )
    assert replay.status_code == 401


async def test_totp_challenge_is_single_use_and_expires(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice", totp_enabled=True)
    client = make_client()
    token = (await _password_step(client)).json()["challenge_token"]
    async with factory.sessionmaker() as db:
        await db.execute(
            update(LoginChallenge).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await db.commit()
    expired = await client.post(
        "/api/auth/login/totp", json={"challenge_token": token, "code": factory.totp_code(user)}
    )
    assert expired.status_code == 401
    assert (await factory.audit("auth.login"))[-1].reason == "challenge_invalid"


async def test_totp_challenge_bound_to_source_ip(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice", totp_enabled=True)
    token = (await _password_step(make_client("203.0.113.1"))).json()["challenge_token"]
    response = await make_client("203.0.113.2").post(
        "/api/auth/login/totp", json={"challenge_token": token, "code": factory.totp_code(user)}
    )
    assert response.status_code == 401
    assert (await factory.audit("auth.login"))[-1].reason == "challenge_ip_mismatch"


async def test_state_changing_requests_require_csrf_token(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    token = client.headers.pop(CSRF_HEADER)

    missing = await client.post("/api/tenants", json={"name": "X"})
    assert missing.status_code == 403
    assert missing.json() == {"detail": "csrf_failed"}
    forged = await client.post("/api/tenants", json={"name": "X"}, headers={CSRF_HEADER: "nope"})
    assert forged.status_code == 403
    assert len(await factory.audit("security.csrf_rejected")) == 2

    ok = await client.post("/api/tenants", json={"name": "X"}, headers={CSRF_HEADER: token})
    assert ok.status_code == 201
    # Reads need no token.
    assert (await client.get("/api/tenants")).status_code == 200


async def test_logout_revokes_session(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    stolen = dict(client.cookies)
    response = await client.post("/api/auth/logout")
    assert response.status_code == 204
    replay = make_client()
    for name, value in stolen.items():
        replay.cookies.set(name, value, domain="crx.test")
    assert (await replay.get("/api/me")).status_code == 401
    (row,) = await factory.audit("auth.logout")
    assert row.result is AuditResult.SUCCESS


async def test_idle_session_expires(make_client: ClientFactory, factory: Factory) -> None:
    from app.models import UserSession

    await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    async with factory.sessionmaker() as db:
        await db.execute(
            update(UserSession).values(last_seen_at=datetime.now(UTC) - timedelta(hours=1))
        )
        await db.commit()
    assert (await client.get("/api/me")).status_code == 401


async def test_reauth_with_totp(make_client: ClientFactory, factory: Factory) -> None:
    user = await factory.user("alice", totp_enabled=True)
    client = make_client()
    await login(client, "alice", factory=factory, user=user)
    bad = await client.post("/api/auth/reauth", json={"code": "000000"})
    assert bad.status_code == 400
    # The login used the current step; the next step's code is still within the window.
    good = await client.post("/api/auth/reauth", json={"code": factory.totp_code(user, 1)})
    assert good.status_code == 204
    results = [r.result for r in await factory.audit("auth.reauth")]
    assert results == [AuditResult.FAILURE, AuditResult.SUCCESS]


async def test_reauth_requires_totp_enrolled(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    response = await client.post("/api/auth/reauth", json={"code": "123456"})
    assert response.status_code == 403


async def test_password_is_rehashed_when_parameters_change(
    make_client: ClientFactory, factory: Factory
) -> None:
    from argon2 import PasswordHasher

    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(PASSWORD)
    user = await factory.user("alice")
    async with factory.sessionmaker() as db:
        await db.execute(update(User).where(User.id == user.id).values(password_hash=weak))
        await db.commit()
    assert (await _password_step(make_client())).status_code == 200
    assert (await factory.reload(user)).password_hash != weak


def test_totp_codes_from_authenticator_apps_verify() -> None:
    from app.auth import totp

    secret = totp.new_secret()
    code = pyotp.TOTP(secret).now()
    step = totp.verify(secret, code, None)
    assert step is not None
    assert totp.verify(secret, code, step) is None  # replay
    assert totp.verify(secret, "12345", None) is None
    assert totp.verify(secret, "abcdef", None) is None
    uri = totp.provisioning_uri(secret, "alice")
    assert uri.startswith("otpauth://totp/CertRoboX:alice?")


async def test_require_recent_totp_dependency(
    app: FastAPI, make_client: ClientFactory, factory: Factory
) -> None:
    """The guard future sensitive routes (private key download...) will use."""
    from fastapi import Depends

    from app.api.deps import require_recent_totp
    from app.models import UserSession

    async def sensitive() -> dict[str, bool]:
        return {"ok": True}

    app.add_api_route(
        "/api/test-sensitive", sensitive, dependencies=[Depends(require_recent_totp())]
    )
    user = await factory.user("alice", totp_enabled=True)
    await factory.user("bob")

    with_totp = make_client()
    await login(with_totp, "alice", factory=factory, user=user)
    assert (await with_totp.get("/api/test-sensitive")).status_code == 200

    async with factory.sessionmaker() as db:
        await db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id)
            .values(totp_verified_at=datetime.now(UTC) - timedelta(minutes=6))
        )
        await db.commit()
    stale = await with_totp.get("/api/test-sensitive")
    assert stale.status_code == 403
    assert stale.json() == {"detail": {"code": "reauth_required"}}
    reauth = await with_totp.post("/api/auth/reauth", json={"code": factory.totp_code(user, 1)})
    assert reauth.status_code == 204
    assert (await with_totp.get("/api/test-sensitive")).status_code == 200

    password_only = make_client()
    await login(password_only, "bob")
    assert (await password_only.get("/api/test-sensitive")).status_code == 403
