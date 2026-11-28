"""Login page: /api/auth/options and identifier-first discovery with its rate limit."""

import pytest
from sqlalchemy import update

from app.models import Tenant, TenantIdp
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.sso_fixtures import SamlTestIdp
from tests.sso_helpers import saml_idp, saml_login


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


async def test_options_reveal_only_whether_sso_is_on(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    client = make_client()
    assert (await client.get("/api/auth/options")).json() == {"sso_enabled": False}
    idp = await saml_idp(factory, SamlTestIdp(), acme, name="Secret Customer SSO", enabled=False)
    assert (await client.get("/api/auth/options")).json() == {"sso_enabled": False}
    async with factory.sessionmaker() as db:
        await db.execute(update(TenantIdp).where(TenantIdp.id == idp.id).values(enabled=True))
        await db.commit()
    response = await client.get("/api/auth/options")
    assert response.json() == {"sso_enabled": True}
    assert "Secret" not in response.text


async def test_discovery_paths(make_client: ClientFactory, factory: Factory, acme: Tenant) -> None:
    test_idp = SamlTestIdp()
    idp = await saml_idp(factory, test_idp, acme, name="Acme SSO")
    await factory.user("local-alice", tenant=acme, email="alice@acme.test")
    await factory.user("ext-bob", tenant=acme, sso_only=True, email="bob@acme.test")
    client = make_client()

    async def ask(identifier: str) -> dict[str, object]:
        response = await client.post("/api/auth/discover", json={"identifier": identifier})
        assert response.status_code == 200, response.text
        return response.json()  # type: ignore[no-any-return]

    sso = {"next": "sso", "idp_id": str(idp.id), "idp_name": "Acme SSO", "idp_type": "saml"}
    password = {"next": "password", "idp_id": None, "idp_name": None, "idp_type": None}
    # Local accounts always get the password field (emergency local login included).
    assert await ask("local-alice") == password
    assert await ask("alice@acme.test") == password
    # External accounts: by the email domain of the account...
    assert await ask("ext-bob") == sso
    # ...or of the identifier (new users of the domain, e.g. auto-creation).
    assert await ask("new.person@ACME.test") == sso
    # Unknown identifiers look like local accounts.
    assert await ask("nobody") == password
    assert await ask("x@other.test") == password
    # After a login, the binding decides.
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@elsewhere.test")
    assert await ask("ext-bob") == password
    async with factory.sessionmaker() as db:
        await db.execute(update(TenantIdp).values(enabled=True))
        await db.commit()
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@acme.test")
    login = await saml_login(make_client(), idp, test_idp, name_id="bob@acme.test")
    assert login.status_code == 200
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@elsewhere.test")
    assert await ask("ext-bob") == sso


async def test_disabled_sources_are_never_offered(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    await saml_idp(factory, SamlTestIdp(), acme, enabled=False)
    response = await make_client().post("/api/auth/discover", json={"identifier": "a@acme.test"})
    assert response.json()["next"] == "password"


async def test_rate_limit_per_source_ip(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme)
    client = make_client("198.51.100.20")
    for _ in range(30):
        ok = await client.post("/api/auth/discover", json={"identifier": "alice"})
        assert ok.status_code == 200
    # Ordinary lookups are not audited.
    assert await factory.audit("auth.discover.rate_limited") == []
    for _ in range(3):
        limited = await client.post("/api/auth/discover", json={"identifier": "alice"})
        assert limited.status_code == 429
        assert limited.json() == {"detail": "rate_limited"}
    # Audited once per window, never counted towards the account's lockout.
    [record] = await factory.audit("auth.discover.rate_limited")
    assert str(record.source_ip) == "198.51.100.20"
    assert (await factory.reload(alice)).failed_login_count == 0
    # Another source is not affected.
    other = await make_client("198.51.100.21").post(
        "/api/auth/discover", json={"identifier": "alice"}
    )
    assert other.status_code == 200
    # Nothing at all was written for the lookups themselves.
    assert {r.action for r in await factory.audit()} == {"auth.discover.rate_limited"}
