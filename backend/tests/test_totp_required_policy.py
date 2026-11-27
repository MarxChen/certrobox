"""The password policy's require_totp: enrolment-only sessions, no self-disable, the order with a
pending password change, admin TOTP reset, SSO exemption, the floor, and tenant isolation."""

import pyotp
import pytest
from httpx import AsyncClient

from app.models import AuditResult, Role, Tenant
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login

NEW_PASSWORD = "an entirely new passphrase"


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


async def _status(client: AsyncClient, username: str, password: str = PASSWORD) -> str:
    response = await login(client, username, password)
    status: str = response.json()["status"]
    return status


async def _enrol(client: AsyncClient) -> str:
    setup = await client.post("/api/me/totp/setup")
    assert setup.status_code == 200, setup.text
    secret: str = setup.json()["secret"]
    confirm = await client.post("/api/me/totp/confirm", json={"code": pyotp.TOTP(secret).now()})
    assert confirm.status_code == 204, confirm.text
    return secret


async def test_restricted_session_until_enrolled(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    policy = await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    site = await factory.site(acme, "dc")
    await factory.user("alice", tenant=acme, roles=[(Role.OPERATOR, site)])
    client = make_client()
    assert await _status(client, "alice") == "totp_enrollment_required"

    me = (await client.get("/api/me")).json()
    assert me["restriction"] == "totp_enrollment_required"
    assert me["totp_required"] is True
    # Only the enrolment (and reading what is required) is open.
    for path in ("/api/sites", "/api/tenants", "/api/users", "/api/audit-logs"):
        blocked = await client.get(path)
        assert blocked.status_code == 403, path
        assert blocked.json() == {"detail": {"code": "totp_enrollment_required"}}
    blocked = await client.patch(f"/api/sites/{site.id}", json={"name": "x"})
    assert blocked.status_code == 403
    assert (await client.get("/api/me/password-policy")).json()["rules"]["require_totp"] is True

    (row,) = await factory.audit("totp.enrollment_required")
    assert row.result is AuditResult.SUCCESS
    assert row.tenant_id == acme.id
    assert row.details == {"provider": "local", "required_by": ["password_policy"]}

    await _enrol(client)
    assert (await client.get("/api/sites")).status_code == 200
    assert (await client.get("/api/me")).json()["restriction"] is None
    # Recorded once per restricted session: enrolling does not add another.
    assert len(await factory.audit("totp.enrollment_required")) == 1
    assert policy.require_totp


async def test_audited_once_per_restricted_login(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    await factory.user("alice", tenant=acme)
    for _ in range(2):
        client = make_client()
        await login(client, "alice")
        await client.get("/api/me")
        await client.get("/api/sites")
    assert len(await factory.audit("totp.enrollment_required")) == 2


async def test_cannot_disable_while_required(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme, totp_enabled=True)
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    client = make_client()
    await login(client, "alice", factory=factory, user=alice)
    me = (await client.get("/api/me")).json()
    assert (me["restriction"], me["totp_required"]) == (None, True)
    response = await client.post("/api/me/totp/disable", json={"code": factory.totp_code(alice)})
    assert response.status_code == 409
    assert response.json() == {"detail": "totp_required_by_password_policy"}
    assert (await factory.reload(alice)).totp_enabled is True
    (row,) = await factory.audit("totp.disable")
    assert (row.result, row.reason) == (AuditResult.FAILURE, "totp_required_by_password_policy")


async def test_disable_allowed_without_the_rule(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme, totp_enabled=True)
    client = make_client()
    await login(client, "alice", factory=factory, user=alice)
    assert (await client.get("/api/me")).json()["totp_required"] is False
    # The login used the current step's code; replay protection needs the next one.
    response = await client.post(
        "/api/me/totp/disable", json={"code": factory.totp_code(alice, step_offset=1)}
    )
    assert response.status_code == 204, response.text


async def test_password_change_comes_first(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    await factory.user("alice", tenant=acme, must_change_password=True)
    client = make_client()
    assert await _status(client, "alice") == "ok"
    assert (await client.get("/api/me")).json()["restriction"] == "password_change_required"
    # The enrolment is not audited yet: it is not the pending step.
    assert await factory.audit("totp.enrollment_required") == []
    changed = await client.post(
        "/api/me/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    )
    assert changed.status_code == 204, changed.text

    # Changing the password ends the session; the next login asks for TOTP.
    client = make_client()
    assert await _status(client, "alice", NEW_PASSWORD) == "totp_enrollment_required"
    assert (await client.get("/api/me")).json()["restriction"] == "totp_enrollment_required"
    assert len(await factory.audit("totp.enrollment_required")) == 1
    await _enrol(client)
    assert (await client.get("/api/sites")).status_code == 200


async def test_admin_totp_reset_requires_enrolment_again(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    alice = await factory.user("alice", tenant=acme, totp_enabled=True)
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "acme-admin")
    # The administrator falls under the rule too and must enrol first.
    assert (await admin.get("/api/me")).json()["restriction"] == "totp_enrollment_required"
    await _enrol(admin)

    alice_client = make_client()
    await login(alice_client, "alice", factory=factory, user=alice)
    assert (await alice_client.get("/api/me")).json()["restriction"] is None
    assert (await admin.post(f"/api/users/{alice.id}/totp/reset")).status_code == 204
    # Her session ended; the next login is enrolment-only.
    assert (await alice_client.get("/api/me")).status_code == 401
    alice_client = make_client()
    assert await _status(alice_client, "alice") == "totp_enrollment_required"


async def test_sso_accounts_are_exempt(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    """No local password: the rule does not apply (SSO logins arrive in M1c)."""
    from app.services.passwords import TOTP_BY_PASSWORD_POLICY, totp_required_by

    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    sso = await factory.user("sso", tenant=acme, sso_only=True)
    local = await factory.user("local", tenant=acme)
    async with factory.sessionmaker() as db:
        assert await totp_required_by(db, sso, []) == []
        assert await totp_required_by(db, local, []) == [TOTP_BY_PASSWORD_POLICY]
        # A local account signing in through another provider is not covered either.
        assert await totp_required_by(db, local, [], password_login=False) == []


async def test_system_default_floor_applies_at_run_time(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    """A tenant policy saved without TOTP is still enforced once the system default needs it."""
    await factory.policy("No TOTP", tenant=acme, require_totp=False, is_default=True)
    await factory.user("alice", tenant=acme)
    await factory.user("platform-user")
    client = make_client()
    assert await _status(client, "alice") == "ok"

    await factory.set_system_default_rules(require_totp=True)
    client = make_client()
    assert await _status(client, "alice") == "totp_enrollment_required"
    effective = (await client.get("/api/me/password-policy")).json()
    assert effective["rules"]["require_totp"] is True
    assert effective["policy"]["looser_than_system_default"] == ["require_totp"]
    # Platform accounts use the system default directly.
    assert await _status(make_client(), "platform-user") == "totp_enrollment_required"


async def test_tenant_rule_does_not_reach_other_tenants(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    globex = await factory.tenant("Globex")
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    await factory.user("acme-user", tenant=acme)
    await factory.user("globex-user", tenant=globex)
    await factory.user("platform-user")
    assert await _status(make_client(), "acme-user") == "totp_enrollment_required"
    assert await _status(make_client(), "globex-user") == "ok"
    assert await _status(make_client(), "platform-user") == "ok"
    rows = await factory.audit("totp.enrollment_required")
    assert [r.tenant_id for r in rows] == [acme.id]


async def test_both_reasons_are_recorded(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    from sqlalchemy.dialects.postgresql import insert

    from app.models import SystemSetting

    async with factory.sessionmaker() as db:
        await db.execute(insert(SystemSetting).values(key="require_admin_totp", value=True))
        await db.commit()
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await login(make_client(), "acme-admin")
    (row,) = await factory.audit("totp.enrollment_required")
    assert row.details["required_by"] == ["require_admin_totp", "password_policy"]
