"""Login page: /api/auth/options and identifier-first discovery with its rate limit."""

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update

from app.models import Tenant, TenantIdp
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.sso_fixtures import OidcTestIdp, SamlTestIdp
from tests.sso_helpers import oidc_idp, saml_idp, saml_login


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

    sso = {
        "next": "sso",
        "idp_id": str(idp.id),
        "idp_name": "Acme SSO",
        "idp_type": "saml",
        "idps": None,
    }
    password = {
        "next": "password",
        "idp_id": None,
        "idp_name": None,
        "idp_type": None,
        "idps": None,
    }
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
    # Not bound and no domain match: the customer's only enabled source.
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@elsewhere.test")
    assert await ask("ext-bob") == sso
    # After a login, the binding decides.
    async with factory.sessionmaker() as db:
        await db.execute(update(TenantIdp).values(enabled=True))
        await db.commit()
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@acme.test")
    login = await saml_login(make_client(), idp, test_idp, name_id="bob@acme.test")
    assert login.status_code == 200
    await factory.set_user(await factory.by_username("ext-bob"), email="bob@elsewhere.test")
    assert await ask("ext-bob") == sso


async def _discover(client: AsyncClient, identifier: str) -> dict[str, Any]:
    response = await client.post("/api/auth/discover", json={"identifier": identifier})
    assert response.status_code == 200, response.text
    return response.json()  # type: ignore[no-any-return]


@pytest.fixture
async def globex(factory: Factory) -> Tenant:
    return await factory.tenant("Globex")


@pytest.fixture
async def two_customers(factory: Factory, acme: Tenant, globex: Tenant) -> dict[str, TenantIdp]:
    """Acme with an OIDC and a SAML source, Globex with an OIDC source, one system source."""
    return {
        "acme_oidc": await oidc_idp(
            factory, OidcTestIdp(), acme, name="Acme Google", domains=["acme.test"]
        ),
        "acme_saml": await saml_idp(
            factory, SamlTestIdp(), acme, name="Acme ADFS", domains=["acme-corp.test"]
        ),
        "globex_oidc": await oidc_idp(
            factory,
            OidcTestIdp(issuer="https://op.globex.test"),
            globex,
            name="Globex Entra",
            domains=["globex.test"],
        ),
        "system": await saml_idp(
            factory, SamlTestIdp(), None, name="Platform SSO", domains=["crx-ops.test"]
        ),
    }


def _names(body: dict[str, Any]) -> list[str]:
    if body["next"] == "sso":
        return [body["idp_name"]]
    return [i["idp_name"] for i in body["idps"] or []]


async def test_each_customer_is_led_to_its_own_source_by_domain(
    make_client: ClientFactory, two_customers: dict[str, TenantIdp]
) -> None:
    client = make_client()
    for identifier, key in [
        ("new@acme.test", "acme_oidc"),
        ("new@ACME-CORP.test", "acme_saml"),
        ("new@globex.test", "globex_oidc"),
        ("ops@crx-ops.test", "system"),
    ]:
        response = await client.post("/api/auth/discover", json={"identifier": identifier})
        body = response.json()
        idp = two_customers[key]
        assert body["next"] == "sso"
        assert body["idp_id"] == str(idp.id)
        assert body["idps"] is None
        # Only that source is named: no other source's name or id is in the response at all.
        for other in two_customers.values():
            if other.id != idp.id:
                assert other.name not in response.text
                assert str(other.id) not in response.text


async def test_unbound_external_accounts_get_their_customers_sources(
    make_client: ClientFactory,
    factory: Factory,
    acme: Tenant,
    globex: Tenant,
    two_customers: dict[str, TenantIdp],
) -> None:
    client = make_client()
    # Pre-created on a public mail domain: no source owns gmail.com.
    await factory.user("amy", tenant=acme, sso_only=True, email="amy@gmail.com")
    await factory.user("gary", tenant=globex, sso_only=True, email="gary@gmail.com")
    await factory.user("pat", sso_only=True, email="pat@gmail.com")

    # Acme has two enabled sources: a choice listing only Acme's, by name.
    amy = await _discover(client, "amy")
    assert amy["next"] == "sso_choice"
    assert amy["idp_id"] is None
    assert amy["idps"] == [
        {
            "idp_id": str(two_customers["acme_saml"].id),
            "idp_name": "Acme ADFS",
            "idp_type": "saml",
        },
        {
            "idp_id": str(two_customers["acme_oidc"].id),
            "idp_name": "Acme Google",
            "idp_type": "oidc",
        },
    ]
    # The email works as the identifier too (it is unique system-wide here).
    assert _names(await _discover(client, "amy@gmail.com")) == ["Acme ADFS", "Acme Google"]
    # Globex has one: straight there.
    gary = await _discover(client, "gary")
    assert (gary["next"], gary["idp_id"]) == ("sso", str(two_customers["globex_oidc"].id))
    # A platform account: only the system-level sources.
    assert _names(await _discover(client, "pat")) == ["Platform SSO"]

    # Disabled sources are never listed: one left, so no choice any more.
    async with factory.sessionmaker() as db:
        await db.execute(
            update(TenantIdp)
            .where(TenantIdp.id == two_customers["acme_saml"].id)
            .values(enabled=False)
        )
        await db.commit()
    amy = await _discover(client, "amy")
    assert (amy["next"], amy["idp_name"]) == ("sso", "Acme Google")


async def test_a_matching_domain_beats_the_choice(
    make_client: ClientFactory,
    factory: Factory,
    acme: Tenant,
    two_customers: dict[str, TenantIdp],
) -> None:
    await factory.user("carl", tenant=acme, sso_only=True, email="carl@acme-corp.test")
    body = await _discover(make_client(), "carl")
    assert (body["next"], body["idp_name"]) == ("sso", "Acme ADFS")


async def test_another_customers_domain_never_leads_an_account_there(
    make_client: ClientFactory,
    factory: Factory,
    acme: Tenant,
    two_customers: dict[str, TenantIdp],
) -> None:
    """An Acme account whose email is on Globex's domain gets Acme's sources, not Globex's."""
    await factory.user("odd", tenant=acme, sso_only=True, email="odd@globex.test")
    response = await make_client().post("/api/auth/discover", json={"identifier": "odd"})
    assert _names(response.json()) == ["Acme ADFS", "Acme Google"]
    assert "Globex" not in response.text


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
