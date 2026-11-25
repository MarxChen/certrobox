"""require_admin_totp applies to system_admin, tenant_admin and site_admin only."""

import pyotp
import pytest
from sqlalchemy.dialects.postgresql import insert

from app.models import Role, SystemSetting
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login


async def _enable_policy(factory: Factory) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(insert(SystemSetting).values(key="require_admin_totp", value=True))
        await db.commit()


@pytest.mark.parametrize(
    ("role", "site_scoped", "restricted"),
    [
        (Role.SYSTEM_ADMIN, False, True),
        (Role.TENANT_ADMIN, False, True),
        (Role.SITE_ADMIN, True, True),
        (Role.OPERATOR, False, False),
        (Role.READONLY, True, False),
        (Role.AUDITOR, False, False),
    ],
)
async def test_policy_scope(
    make_client: ClientFactory, factory: Factory, role: Role, site_scoped: bool, restricted: bool
) -> None:
    await _enable_policy(factory)
    tenant = None if role is Role.SYSTEM_ADMIN else await factory.tenant("T")
    site = await factory.site(tenant, "dc") if site_scoped and tenant else None
    await factory.user("alice", tenant=tenant, roles=[(role, site)])
    client = make_client()
    response = await login(client, "alice")
    expected = "totp_enrollment_required" if restricted else "ok"
    assert response.json()["status"] == expected
    me = (await client.get("/api/me")).json()
    assert me["restriction"] == ("totp_enrollment_required" if restricted else None)
    sites = await client.get("/api/sites")
    assert sites.status_code == (403 if restricted else 200)


async def test_enrolment_lifts_the_restriction(
    make_client: ClientFactory, factory: Factory
) -> None:
    await _enable_policy(factory)
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    assert (await client.get("/api/tenants")).status_code == 403

    setup = await client.post("/api/me/totp/setup")
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/CertRoboX:root")
    confirm = await client.post("/api/me/totp/confirm", json={"code": pyotp.TOTP(secret).now()})
    assert confirm.status_code == 204
    assert (await client.get("/api/tenants")).status_code == 200

    # Under the policy an administrator cannot switch TOTP off again.
    disable = await client.post("/api/me/totp/disable", json={"code": pyotp.TOTP(secret).now()})
    assert disable.status_code == 409
    assert disable.json() == {"detail": "totp_required_by_policy"}

    # The secret is stored only as a vault blob, never in the audit log.
    for row in await factory.audit():
        assert secret not in str(row.details)
    fresh = await factory.by_username("root")
    assert fresh.totp_enabled
    assert fresh.totp_secret_enc is not None
    assert secret.encode() not in fresh.totp_secret_enc


async def test_totp_enrolment_without_policy(make_client: ClientFactory, factory: Factory) -> None:
    await factory.user("alice")
    client = make_client()
    await login(client, "alice")
    secret = (await client.post("/api/me/totp/setup")).json()["secret"]
    wrong = await client.post("/api/me/totp/confirm", json={"code": "000000"})
    assert wrong.status_code == 400
    assert (
        await client.post("/api/me/totp/confirm", json={"code": pyotp.TOTP(secret).now()})
    ).status_code == 204
    again = await client.post("/api/me/totp/setup")
    assert again.status_code == 409
    # Next login needs the second factor.
    response = await make_client().post(
        "/api/auth/login", json={"username": "alice", "password": PASSWORD}
    )
    assert response.json()["status"] == "totp_required"
