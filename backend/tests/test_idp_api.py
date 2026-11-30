"""External account source management: permissions, write-only secrets, domains, audit."""

import logging
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.exc import IntegrityError

from app.models import Role, SystemSetting, Tenant, TenantIdpDomain
from app.services.system_settings import DEFAULT_PUBLIC_EMAIL_DOMAINS
from tests.conftest import ClientFactory
from tests.helpers import Factory, login
from tests.sso_fixtures import SamlTestIdp

SECRET = "super-secret-client-value-1234"


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


@pytest.fixture
async def tenant_admin(make_client: ClientFactory, factory: Factory, acme: Tenant) -> AsyncClient:
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    client = make_client()
    await login(client, "acme-admin")
    return client


async def _create(client: AsyncClient, kind: str, tenant: Tenant | None, name: str = "SSO") -> dict:
    body: dict[str, object] = {"type": kind, "name": name}
    if tenant is not None:
        body["tenant_id"] = str(tenant.id)
    response = await client.post("/api/identity-providers", json=body)
    assert response.status_code == 201, response.text
    return response.json()  # type: ignore[no-any-return]


async def test_saml_source_lifecycle(root: AsyncClient, factory: Factory, acme: Tenant) -> None:
    created = await _create(root, "saml", acme)
    assert created["enabled"] is False
    assert created["configured"] is False
    assert created["secrets_set"] == ["sp_private_key"]
    assert created["sp_cert"]["not_after"]
    urls = created["redirect_urls"]
    assert urls["acs_url"] == f"https://crx.test/api/auth/sso/saml/{created['id']}/acs"
    assert urls["entity_id"] == f"https://crx.test/api/auth/sso/saml/{created['id']}/metadata"
    assert "PRIVATE KEY" not in str(created)
    # Cannot be enabled before the IdP is known.
    early = await root.patch(f"/api/identity-providers/{created['id']}", json={"enabled": True})
    assert early.status_code == 422
    assert early.json()["detail"]["code"] == "idp_not_configured"
    assert set(early.json()["detail"]["fields"]) == {"idp_entity_id", "idp_sso_url", "idp_certs"}

    test_idp = SamlTestIdp()
    configured = await root.patch(
        f"/api/identity-providers/{created['id']}",
        json={
            "saml_metadata_xml": test_idp.metadata_xml(),
            "domains": ["Acme.TEST", "@sub.acme.test"],
            "config": {"email_attribute": "mail"},
            "enabled": True,
        },
    )
    assert configured.status_code == 200, configured.text
    body = configured.json()
    assert body["enabled"] is True
    assert body["config"]["idp_entity_id"] == test_idp.entity_id
    assert body["config"]["email_attribute"] == "mail"
    assert body["domains"] == ["acme.test", "sub.acme.test"]
    assert len(body["idp_certs"]) == 1
    assert body["cert_not_after"]

    old_cert = body["config"]["sp_cert"]
    rotated = await root.post(f"/api/identity-providers/{created['id']}/sp-key/rotate")
    assert rotated.status_code == 200
    assert rotated.json()["config"]["sp_cert"] != old_cert
    actions = [r.action for r in await factory.audit() if r.action.startswith("idp.")]
    assert actions == ["idp.create", "idp.update", "idp.update", "idp.sp_key_rotate"]

    deleted = await root.delete(f"/api/identity-providers/{created['id']}")
    assert deleted.status_code == 204
    assert (await root.get(f"/api/identity-providers/{created['id']}")).status_code == 404


async def test_client_secret_is_write_only(
    root: AsyncClient, factory: Factory, acme: Tenant, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    created = await _create(root, "oidc", acme)
    updated = await root.patch(
        f"/api/identity-providers/{created['id']}",
        json={
            "client_secret": SECRET,
            "config": {"issuer": "https://accounts.google.com/", "client_id": "cid"},
        },
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["secrets_set"] == ["client_secret"]
    assert body["config"]["issuer"] == "https://accounts.google.com"
    assert body["configured"] is True
    redirect = f"https://crx.test/api/auth/sso/oidc/{created['id']}/callback"
    assert body["redirect_urls"]["redirect_uri"] == redirect
    for response in (updated, await root.get(f"/api/identity-providers/{created['id']}")):
        assert SECRET not in response.text
    assert SECRET not in (await root.get("/api/identity-providers")).text
    # Neither the audit log nor any log line has it.
    records = await factory.audit()
    assert all(SECRET not in str(r.details) for r in records)
    [update] = [r for r in records if r.action == "idp.update"]
    assert update.details["secrets_changed"] == ["client_secret"]
    assert SECRET not in caplog.text
    # Clearing it.
    cleared = await root.patch(
        f"/api/identity-providers/{created['id']}", json={"client_secret": ""}
    )
    assert cleared.json()["secrets_set"] == []


async def test_invalid_config_is_rejected(root: AsyncClient, acme: Tenant) -> None:
    created = await _create(root, "oidc", acme)
    url = f"/api/identity-providers/{created['id']}"
    bad_issuer = await root.patch(url, json={"config": {"issuer": "ftp://x"}})
    assert bad_issuer.status_code == 422
    assert bad_issuer.json()["detail"] == {"code": "invalid_config", "fields": ["issuer"]}
    no_openid = await root.patch(url, json={"config": {"scopes": ["email"]}})
    assert no_openid.status_code == 422
    unknown = await root.patch(url, json={"config": {"nope": 1}})
    assert unknown.status_code == 422
    saml_only = await root.patch(url, json={"saml_metadata_xml": "<x/>"})
    assert saml_only.json()["detail"] == "saml_metadata_not_applicable"
    saml = await _create(root, "saml", acme, name="SAML")
    bad_meta = await root.patch(
        f"/api/identity-providers/{saml['id']}", json={"saml_metadata_xml": "<x/>"}
    )
    assert bad_meta.json()["detail"] == "invalid_idp_metadata"
    sp_cert = await root.patch(
        f"/api/identity-providers/{saml['id']}", json={"config": {"sp_cert": "forged"}}
    )
    assert sp_cert.json()["config"]["sp_cert"] == saml["config"]["sp_cert"]


async def test_domains_are_platform_only_and_unique(
    root: AsyncClient, tenant_admin: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    globex = await factory.tenant("Globex")
    mine = await _create(tenant_admin, "oidc", acme)
    denied = await tenant_admin.patch(
        f"/api/identity-providers/{mine['id']}", json={"domains": ["acme.test"]}
    )
    assert denied.status_code == 403
    assert denied.json()["detail"] == "idp_domains_platform_only"
    ok = await root.patch(f"/api/identity-providers/{mine['id']}", json={"domains": ["acme.test"]})
    assert ok.status_code == 200
    other = await _create(root, "saml", globex)
    taken = await root.patch(
        f"/api/identity-providers/{other['id']}", json={"domains": ["ACME.test", "globex.test"]}
    )
    assert taken.status_code == 409
    assert taken.json()["detail"] == {"code": "idp_domain_taken", "domains": ["acme.test"]}
    invalid = await root.patch(
        f"/api/identity-providers/{other['id']}", json={"domains": ["not a domain"]}
    )
    assert invalid.status_code == 422
    # The tenant administrator still manages everything else of its own source.
    renamed = await tenant_admin.patch(
        f"/api/identity-providers/{mine['id']}", json={"name": "Acme Google", "auto_create": True}
    )
    assert renamed.status_code == 200
    assert renamed.json()["domains"] == ["acme.test"]


async def test_one_domain_one_source_across_levels_and_in_the_database(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    """A customer's source and a system-level source cannot share a domain either; the primary
    key on tenant_idp_domain enforces it even past the API."""
    customer = await _create(root, "oidc", acme, name="Acme")
    system = await _create(root, "saml", None, name="Staff")
    ok = await root.patch(f"/api/identity-providers/{system['id']}", json={"domains": ["ops.test"]})
    assert ok.status_code == 200
    taken = await root.patch(
        f"/api/identity-providers/{customer['id']}", json={"domains": ["@Ops.test."]}
    )
    assert taken.status_code == 409
    assert taken.json()["detail"] == {"code": "idp_domain_taken", "domains": ["ops.test"]}
    [failed] = [r for r in await factory.audit("idp.update") if r.result == "failure"]
    assert failed.details["domains_taken"] == ["ops.test"]

    async with factory.sessionmaker() as db:
        db.add(TenantIdpDomain(domain="OPS.test", idp_id=uuid.UUID(customer["id"])))
        with pytest.raises(IntegrityError):
            await db.commit()


async def test_public_mail_domains_cannot_be_a_sources_domain(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    idp = await _create(root, "oidc", acme, name="Acme Google")
    url = f"/api/identity-providers/{idp['id']}"
    for domains in (["gmail.com"], ["acme.test", "Outlook.com"], ["@yahoo.com.tw"]):
        refused = await root.patch(url, json={"domains": domains})
        assert refused.status_code == 422, domains
        assert refused.json()["detail"]["code"] == "idp_domain_public"
    assert (await root.patch(url, json={"domains": ["acme.test"]})).status_code == 200

    # The list is a system setting: the defaults include the common providers...
    settings = (await root.get("/api/settings")).json()
    assert {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com"} <= set(
        settings["public_email_domains"]
    )
    assert {"yahoo.com", "icloud.com"} <= set(settings["public_email_domains"])
    # ...and can be changed: normalized, de-duplicated and sorted, with the change audited.
    changed = await root.patch(
        "/api/settings",
        json={"public_email_domains": ["Mail.Example.test", "gmail.com", "@mail.example.test"]},
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["public_email_domains"] == ["gmail.com", "mail.example.test"]
    [record] = [r for r in await factory.audit("settings.update") if r.result == "success"]
    assert record.details["changes"]["public_email_domains"]["new"] == [
        "gmail.com",
        "mail.example.test",
    ]
    # Unchanged lists are not recorded as a change.
    await root.patch(
        "/api/settings", json={"public_email_domains": ["mail.example.test", "gmail.com"]}
    )
    successes = [r for r in await factory.audit("settings.update") if r.result == "success"]
    assert successes[-1].details["changes"] == {}
    # outlook.com is no longer listed, so a source may own it now; mail.example.test may not.
    assert (await root.patch(url, json={"domains": ["outlook.com"]})).status_code == 200
    refused = await root.patch(url, json={"domains": ["mail.example.test"]})
    assert refused.json()["detail"] == {
        "code": "idp_domain_public",
        "domains": ["mail.example.test"],
    }

    # A domain a source already owns cannot be listed as public.
    in_use = await root.patch(
        "/api/settings", json={"public_email_domains": ["gmail.com", "OUTLOOK.com"]}
    )
    assert in_use.status_code == 422
    assert in_use.json()["detail"] == {"code": "public_domain_in_use", "domains": ["outlook.com"]}
    assert (
        await root.patch("/api/settings", json={"public_email_domains": ["not a domain"]})
    ).status_code == 422


async def test_a_malformed_stored_public_domain_list_falls_back_to_the_defaults(
    root: AsyncClient, factory: Factory
) -> None:
    async with factory.sessionmaker() as db:
        db.add(SystemSetting(key="public_email_domains", value={"not": "a list"}))
        await db.commit()
    body = (await root.get("/api/settings")).json()
    assert body["public_email_domains"] == list(DEFAULT_PUBLIC_EMAIL_DOMAINS)


async def test_tenant_admin_scope(
    root: AsyncClient, tenant_admin: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    system = await _create(root, "saml", None, name="Staff")
    globex = await factory.tenant("Globex")
    theirs = await _create(root, "oidc", globex)
    mine = await _create(tenant_admin, "oidc", acme)
    listed = {i["id"] for i in (await tenant_admin.get("/api/identity-providers")).json()}
    assert listed == {mine["id"]}
    for idp in (system, theirs):
        assert (await tenant_admin.get(f"/api/identity-providers/{idp['id']}")).status_code == 404
    assert (
        await tenant_admin.post("/api/identity-providers", json={"type": "saml", "name": "S"})
    ).status_code == 403
    everything = {i["id"] for i in (await root.get("/api/identity-providers")).json()}
    assert everything == {system["id"], theirs["id"], mine["id"]}
    only_system = (await root.get("/api/identity-providers?level=system")).json()
    assert [i["id"] for i in only_system] == [system["id"]]
    assert only_system[0]["tenant_name"] is None


async def test_names_mappings_and_system_level_rules(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    globex = await factory.tenant("Globex")
    other_site = await factory.site(globex, "G-DC")
    site = await factory.site(acme, "A-DC")
    first = await _create(root, "oidc", acme, name="Same")
    dup = await root.post(
        "/api/identity-providers",
        json={"type": "saml", "name": "Same", "tenant_id": str(acme.id)},
    )
    assert dup.status_code == 409
    assert dup.json()["detail"] == "idp_name_taken"
    url = f"/api/identity-providers/{first['id']}"
    foreign = await root.patch(
        url,
        json={
            "role_mappings": [
                {
                    "source": "groups",
                    "value": "x",
                    "role": "site_admin",
                    "site_id": str(other_site.id),
                }
            ]
        },
    )
    assert foreign.json()["detail"] == "site_not_in_idp_tenant"
    admin = await root.patch(
        url, json={"role_mappings": [{"source": "groups", "value": "x", "role": "system_admin"}]}
    )
    assert admin.json()["detail"] == "invalid_role_mapping"
    good = await root.patch(
        url,
        json={
            "role_mappings": [
                {"source": "groups", "value": "dc", "role": "site_admin", "site_id": str(site.id)}
            ]
        },
    )
    assert good.status_code == 200
    system = await _create(root, "oidc", None, name="Staff")
    auto = await root.patch(f"/api/identity-providers/{system['id']}", json={"auto_create": True})
    assert auto.json()["detail"] == "idp_system_no_auto_create"


async def test_external_account_creation(root: AsyncClient, factory: Factory, acme: Tenant) -> None:
    created = await root.post(
        "/api/users",
        json={
            "username": "ext",
            "account_type": "external",
            "email": "ext@acme-corp.com",
            "tenant_id": str(acme.id),
            "roles": [{"role": "readonly"}],
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["account_type"] == "external"
    assert body["must_change_password"] is False
    assert body["generated_password"] is None
    # No local password to reset, and system_admin is out of reach.
    reset = await root.post(f"/api/users/{body['id']}/password", json={"generate": True})
    assert reset.status_code == 409
    assert reset.json()["detail"] == "no_local_password"
    platform = await root.post(
        "/api/users",
        json={"username": "ext-admin", "account_type": "external", "email": "a@crx-corp.com"},
    )
    assert platform.status_code == 201
    role = await root.post(
        f"/api/users/{platform.json()['id']}/roles", json={"role": "system_admin"}
    )
    assert role.status_code == 422
    assert role.json()["detail"] == "system_admin_requires_local"
    with_admin = await root.post(
        "/api/users",
        json={
            "username": "ext-admin2",
            "account_type": "external",
            "email": "b@crx-corp.com",
            "roles": [{"role": "system_admin"}],
        },
    )
    assert with_admin.status_code == 422
    # External accounts need an email and take no password.
    for bad in (
        {"username": "x1", "account_type": "external"},
        {
            "username": "x2",
            "account_type": "external",
            "email": "x@a-corp.com",
            "password": "y" * 20,
        },
    ):
        assert (await root.post("/api/users", json=bad)).status_code == 422


async def test_identity_bindings_can_be_listed_and_removed(
    make_client: ClientFactory, root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    from tests.sso_helpers import saml_idp, saml_login

    test_idp = SamlTestIdp()
    idp = await saml_idp(factory, test_idp, acme)
    alice = await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    alice_client = make_client()
    assert (await saml_login(alice_client, idp, test_idp)).status_code == 200
    listed = (await root.get(f"/api/users/{alice.id}/identities")).json()
    assert [(i["idp_name"], i["subject"], i["idp_type"]) for i in listed] == [
        ("Acme SSO", "alice@acme.test", "saml")
    ]
    removed = await root.delete(f"/api/users/{alice.id}/identities/{listed[0]['id']}")
    assert removed.status_code == 204
    assert (await root.get(f"/api/users/{alice.id}/identities")).json() == []
    # Removing a binding ends the account's sessions.
    assert (await alice_client.get("/api/me")).status_code == 401
    [record] = await factory.audit("user_identity.delete")
    assert record.details["subject"] == "alice@acme.test"
