"""An administrator resetting another account's TOTP: sessions revoked, audited either way."""

from httpx import AsyncClient
from sqlalchemy import select

from app.models import AuditResult, Role, User, UserSession
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, arm_csrf, login


async def _sessions(factory: Factory, user: User) -> list[UserSession]:
    async with factory.sessionmaker() as db:
        return list(await db.scalars(select(UserSession).where(UserSession.user_id == user.id)))


async def _login_twice(
    make_client: ClientFactory, factory: Factory, user: User
) -> list[AsyncClient]:
    """Two sessions; each login needs a distinct step (codes cannot be replayed)."""
    clients = [make_client(), make_client()]
    for offset, client in enumerate(clients):
        started = await client.post(
            "/api/auth/login", json={"username": user.username, "password": PASSWORD}
        )
        assert started.json()["status"] == "totp_required"
        done = await client.post(
            "/api/auth/login/totp",
            json={
                "challenge_token": started.json()["challenge_token"],
                "code": factory.totp_code(user, step_offset=offset),
            },
        )
        assert done.status_code == 200, done.text
        arm_csrf(client)
    return clients


async def test_reset_revokes_all_sessions_and_is_audited(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("admin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    target = await factory.user(
        "bob", tenant=tenant, roles=[(Role.READONLY, None)], totp_enabled=True
    )
    bob_clients = await _login_twice(make_client, factory, target)
    admin = make_client()
    await login(admin, "admin")

    assert (await admin.post(f"/api/users/{target.id}/totp/reset")).status_code == 204

    for client in bob_clients:
        assert (await client.get("/api/me")).status_code == 401
    sessions = await _sessions(factory, target)
    assert len(sessions) == 2
    assert {(s.revoked_at is not None, s.revoked_reason) for s in sessions} == {
        (True, "totp_reset")
    }
    fresh = await factory.reload(target)
    assert not fresh.totp_enabled
    assert fresh.totp_secret_enc is None
    assert fresh.totp_pending_secret_enc is None
    assert fresh.totp_last_step is None
    assert (await admin.get("/api/me")).status_code == 200

    (row,) = await factory.audit("totp.reset")
    assert row.result is AuditResult.SUCCESS
    assert (row.actor_label, row.object_type, row.object_id) == ("admin", "user", str(target.id))
    assert row.tenant_id == tenant.id
    # No secret material in the record.
    assert factory.totp_secrets[target.id] not in str(row.details)


async def test_refused_resets_are_audited_and_keep_sessions(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant, other = await factory.tenant("T"), await factory.tenant("Other")
    site = await factory.site(tenant, "DC")
    target = await factory.user(
        "bob", tenant=tenant, roles=[(Role.READONLY, None)], totp_enabled=True
    )
    (bob,) = (await _login_twice(make_client, factory, target))[:1]
    callers = [
        ("ro", tenant, Role.READONLY, None, 404),  # no user.read: cannot see the account
        ("aud", tenant, Role.AUDITOR, None, 404),
        ("sadmin", tenant, Role.SITE_ADMIN, site, 404),
        ("foreign", other, Role.TENANT_ADMIN, None, 404),
    ]
    for username, home, role, scope, status in callers:
        await factory.user(username, tenant=home, roles=[(role, scope)])
        client = make_client()
        await login(client, username)
        response = await client.post(f"/api/users/{target.id}/totp/reset")
        assert response.status_code == status, username
    # The account can see itself but has no user.manage: 403 (self-service is /api/me/totp).
    assert (await bob.post(f"/api/users/{target.id}/totp/reset")).status_code == 403

    assert (await bob.get("/api/me")).status_code == 200
    assert all(s.revoked_at is None for s in await _sessions(factory, target))
    assert (await factory.reload(target)).totp_enabled
    rows = await factory.audit("totp.reset")
    assert [(r.actor_label, r.result, r.reason) for r in rows] == [
        *[(username, AuditResult.FAILURE, "not_found") for username, *_ in callers],
        ("bob", AuditResult.FAILURE, "forbidden"),
    ]
    assert all(r.object_id == str(target.id) for r in rows)
