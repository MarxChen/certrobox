"""Account trusted IPs at login and on every request; forged forwarding headers do not help."""

from typing import Any

import pytest
from argon2 import PasswordHasher

import app.auth.passwords as passwords
from app.models import AuditResult, Role
from tests.conftest import PROXY_PEER, ClientFactory
from tests.helpers import PASSWORD, Factory, login

TRUSTED = "203.0.113.0/24"
INSIDE = "203.0.113.20"
OUTSIDE = "198.51.100.99"


async def _login(client: Any, password: str = PASSWORD, **kw: Any) -> Any:
    return await client.post(
        "/api/auth/login", json={"username": "alice", "password": password}, **kw
    )


async def test_empty_list_allows_any_source(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)])
    response = await _login(make_client(OUTSIDE))
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_source_in_list_can_log_in(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    response = await _login(make_client(INSIDE))
    assert response.status_code == 200


async def test_untrusted_source_is_rejected_like_a_wrong_password(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    untrusted = await _login(make_client(OUTSIDE))
    wrong_password = await _login(make_client(INSIDE), password="wrong password!!")

    assert untrusted.status_code == wrong_password.status_code == 401
    assert untrusted.json() == wrong_password.json() == {"detail": "login_failed"}
    assert "set-cookie" not in untrusted.headers

    rows = await factory.audit("auth.login")
    assert [(r.result, r.reason) for r in rows] == [
        (AuditResult.FAILURE, "source_ip_not_trusted"),
        (AuditResult.FAILURE, "invalid_password"),
    ]
    assert str(rows[0].source_ip) == OUTSIDE


async def test_untrusted_source_does_not_count_towards_lockout(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    outside = make_client(OUTSIDE)
    for _ in range(12):  # well beyond login_max_failures (5)
        assert (await _login(outside, password="guess-guess-guess")).status_code == 401

    fresh = await factory.reload(user)
    assert fresh.failed_login_count == 0
    assert fresh.locked_until is None
    assert not await factory.audit("account.locked")
    # The real user, from a trusted source, is unaffected.
    assert (await _login(make_client(INSIDE))).status_code == 200


class CountingHasher:
    def __init__(self) -> None:
        self.real = PasswordHasher()
        self.verify_calls = 0

    def verify(self, hash: str, password: str) -> bool:
        self.verify_calls += 1
        return self.real.verify(hash, password)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)


@pytest.mark.parametrize(
    ("username", "source"),
    [
        ("alice", OUTSIDE),  # untrusted source
        ("nobody", INSIDE),  # unknown account
        ("alice", INSIDE),  # wrong password
    ],
)
async def test_every_failure_path_runs_argon2_once(
    make_client: ClientFactory,
    factory: Factory,
    monkeypatch: pytest.MonkeyPatch,
    username: str,
    source: str,
) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    hasher = CountingHasher()
    monkeypatch.setattr(passwords, "_hasher", hasher)
    password = PASSWORD if username == "alice" and source == OUTSIDE else "wrong password!!"
    response = await make_client(source).post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 401
    assert hasher.verify_calls == 1


async def test_disabled_account_also_runs_argon2(
    make_client: ClientFactory, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)])
    async with factory.sessionmaker() as db:
        fresh = await db.get(type(user), user.id)
        assert fresh is not None
        fresh.is_active = False
        await db.commit()
    hasher = CountingHasher()
    monkeypatch.setattr(passwords, "_hasher", hasher)
    assert (await _login(make_client(INSIDE))).status_code == 401
    assert hasher.verify_calls == 1


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Forwarded-For": INSIDE},
        {"X-Real-IP": INSIDE},
        {"Forwarded": f"for={INSIDE}"},
        {"X-Forwarded-For": f"{INSIDE}, {OUTSIDE}", "X-Real-IP": INSIDE},
    ],
)
async def test_forged_forwarding_headers_cannot_bypass_trusted_ip(
    make_client: ClientFactory, factory: Factory, headers: dict[str, str]
) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    response = await _login(make_client(OUTSIDE), headers=headers)
    assert response.status_code == 401
    (row,) = await factory.audit("auth.login")
    assert row.reason == "source_ip_not_trusted"
    assert str(row.source_ip) == OUTSIDE


async def test_real_ip_from_nginx_is_honoured(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    via_nginx = make_client(PROXY_PEER)
    assert (await _login(via_nginx, headers={"X-Real-IP": INSIDE})).status_code == 200
    # ...and nginx reporting an outside client is rejected.
    other = make_client(PROXY_PEER)
    assert (await _login(other, headers={"X-Real-IP": OUTSIDE})).status_code == 401


async def test_session_is_revoked_when_source_changes(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    inside = make_client(INSIDE)
    await login(inside, "alice")
    assert (await inside.get("/api/me")).status_code == 200

    # Same session cookie, presented from an untrusted source (e.g. a stolen cookie).
    outside = make_client(OUTSIDE)
    outside.cookies = inside.cookies
    assert (await outside.get("/api/me")).status_code == 401

    # The session is gone for good, even back from the trusted source.
    assert (await inside.get("/api/me")).status_code == 401
    (row,) = await factory.audit("session.ip_rejected")
    assert row.result is AuditResult.FAILURE
    assert str(row.source_ip) == OUTSIDE


async def test_forged_header_cannot_keep_a_session_alive(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=[TRUSTED])
    inside = make_client(INSIDE)
    await login(inside, "alice")
    outside = make_client(OUTSIDE)
    outside.cookies = inside.cookies
    response = await outside.get(
        "/api/me", headers={"X-Real-IP": INSIDE, "X-Forwarded-For": INSIDE}
    )
    assert response.status_code == 401


async def test_ipv6_trusted_network(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice", roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=["2001:db8:1::/48"])
    assert (await _login(make_client("2001:db8:1::5"))).status_code == 200
    assert (await _login(make_client("2001:db8:2::5"))).status_code == 401
    assert (await _login(make_client(INSIDE))).status_code == 401
