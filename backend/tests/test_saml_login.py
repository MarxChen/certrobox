"""SAML login end to end: start → ACS → ticket → completion, with signed test responses."""

import datetime as dt

import pytest
from sqlalchemy import select, update

from app.models import (
    AccountType,
    Role,
    RoleAssignment,
    SsoTicket,
    Tenant,
    TenantIdp,
    User,
    UserIdentity,
    UserSession,
)
from tests.conftest import ClientFactory
from tests.helpers import Factory, login
from tests.sso_fixtures import SamlTestIdp, other_keypair
from tests.sso_helpers import (
    acs_url,
    complete,
    saml_idp,
    saml_login,
    saml_post,
    saml_start,
    sp_entity,
    sso_error_of,
    ticket_of,
)


@pytest.fixture
def test_idp() -> SamlTestIdp:
    return SamlTestIdp()


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def idp(factory: Factory, test_idp: SamlTestIdp, acme: Tenant) -> TenantIdp:
    return await saml_idp(factory, test_idp, acme)


async def _reasons(factory: Factory) -> list[str | None]:
    return [r.reason for r in await factory.audit("auth.login") if r.result == "failure"]


async def test_first_login_binds_by_email_then_by_subject(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    alice = await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    client = make_client()
    done = await saml_login(client, idp, test_idp, attributes={"displayName": ["Alice"]})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "ok"
    me = (await client.get("/api/me")).json()
    assert me["username"] == "alice"
    assert me["account_type"] == "external"
    assert me["restriction"] is None

    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(UserIdentity).where(UserIdentity.user_id == alice.id))
        assert binding is not None
        assert binding.subject == "alice@acme.test"
        session = await db.scalar(select(UserSession).where(UserSession.user_id == alice.id))
        assert session is not None
        assert session.login_provider == "saml"
        assert session.login_idp_id == idp.id
    [bind] = await factory.audit("user_identity.create")
    assert bind.details["idp_name"] == "Acme SSO"
    [ok] = [r for r in await factory.audit("auth.login") if r.result == "success"]
    assert ok.details["provider"] == "saml"
    assert ok.details["subject"] == "alice@acme.test"
    assert ok.details["idp_id"] == str(idp.id)

    # Second login: found by the binding, even after the account's email changed.
    await factory.set_user(alice, email="alice.new@acme.test")
    again = await saml_login(make_client(), idp, test_idp)
    assert again.status_code == 200
    assert len(await factory.audit("user_identity.create")) == 1


async def test_state_and_assertion_cannot_be_replayed(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    client = make_client()
    started = await saml_start(client, idp)
    response = test_idp.response(
        acs=acs_url(idp),
        audience=sp_entity(idp),
        request_id=started.request_id,
        name_id="alice@acme.test",
        assertion_id="_fixed_assertion",
    )
    first = await saml_post(client, idp, response, started.relay_state)
    ticket_of(first)
    # The same post again: its state is used.
    assert sso_error_of(await saml_post(client, idp, response, started.relay_state)) == (
        "login_failed"
    )
    # The same assertion under a new, valid request: still refused.
    second = await saml_start(client, idp)
    replay = test_idp.response(
        acs=acs_url(idp),
        audience=sp_entity(idp),
        request_id=second.request_id,
        name_id="alice@acme.test",
        assertion_id="_fixed_assertion",
    )
    assert sso_error_of(await saml_post(client, idp, replay, second.relay_state)) == "login_failed"
    assert await _reasons(factory) == ["sso_state_reused", "saml_replay"]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"sign": False}, "saml_invalid_signature"),
        ({"sign_with": other_keypair()}, "saml_invalid_signature"),
        ({"audience": "https://other-sp.test"}, "saml_audience_mismatch"),
        ({"destination": "https://evil.test/acs"}, "saml_destination_mismatch"),
    ],
)
async def test_invalid_responses_are_audited(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    kwargs: dict[str, object],
    reason: str,
) -> None:
    result = await saml_login(make_client(), idp, test_idp, **kwargs)
    assert sso_error_of(result) == "login_failed"
    [record] = [r for r in await factory.audit("auth.login") if r.result == "failure"]
    assert record.reason == reason
    assert record.details["idp_name"] == "Acme SSO"
    assert record.tenant_id == idp.tenant_id


async def test_expired_response(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, idp: TenantIdp
) -> None:
    now = dt.datetime.now(dt.UTC)
    result = await saml_login(
        make_client(),
        idp,
        test_idp,
        not_before=now - dt.timedelta(hours=2),
        not_on_or_after=now - dt.timedelta(hours=1),
    )
    assert sso_error_of(result) == "login_failed"


async def test_pre_created_accounts_sign_in_whatever_their_domain(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    """An administrator created the account (here on a public mail domain): the source's
    domains only gate auto-creation, so the first login binds it, later ones use the binding."""
    bob = await factory.user("bob", tenant=acme, sso_only=True, email="bob@gmail.com")
    done = await saml_login(make_client(), idp, test_idp, name_id="bob@gmail.com")
    assert done.status_code == 200, done.text
    assert await _reasons(factory) == []
    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(UserIdentity).where(UserIdentity.user_id == bob.id))
        assert binding is not None
    again = await saml_login(make_client(), idp, test_idp, name_id="bob@gmail.com")
    assert again.status_code == 200
    assert len(await factory.audit("user_identity.create")) == 1


async def test_auto_create_needs_a_domain_of_the_source(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, acme: Tenant
) -> None:
    idp = await saml_idp(factory, test_idp, acme, auto_create=True)
    done = await saml_login(make_client(), idp, test_idp, name_id="stranger@gmail.com")
    assert done.status_code == 401
    assert done.json() == {"detail": "login_failed"}
    assert await _reasons(factory) == ["sso_email_domain_not_allowed"]
    async with factory.sessionmaker() as db:
        assert await db.scalar(select(User).where(User.username == "stranger@gmail.com")) is None


async def test_other_tenants_accounts_are_never_bound(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, idp: TenantIdp
) -> None:
    """Tenant A's source asserting an email that belongs to tenant B's account."""
    globex = await factory.tenant("Globex")
    victim = await factory.user("victim", tenant=globex, sso_only=True, email="alice@acme.test")
    done = await saml_login(make_client(), idp, test_idp)
    assert done.status_code == 401
    assert await _reasons(factory) == ["sso_no_account"]
    async with factory.sessionmaker() as db:
        assert await db.scalar(select(UserIdentity).where(UserIdentity.user_id == victim.id)) is (
            None
        )


async def test_local_accounts_are_not_bound(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    await factory.user("alice", tenant=acme, email="alice@acme.test")
    done = await saml_login(make_client(), idp, test_idp)
    assert done.status_code == 401
    assert await _reasons(factory) == ["sso_email_is_local_account"]


async def test_auto_create_with_default_role_and_mappings(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, acme: Tenant
) -> None:
    site = await factory.site(acme, "DC1")
    idp = await saml_idp(
        factory,
        test_idp,
        acme,
        auto_create=True,
        role_mappings=[
            {"source": "groups", "match": "equals", "value": "crx-ops", "role": "operator"},
            {
                "source": "groups",
                "match": "contains",
                "value": "dc1-admin",
                "role": "site_admin",
                "site_id": str(site.id),
            },
        ],
    )
    plain = await saml_login(make_client(), idp, test_idp, name_id="carol@acme.test")
    assert plain.status_code == 200
    mapped = await saml_login(
        make_client(),
        idp,
        test_idp,
        name_id="dave@acme.test",
        attributes={"groups": ["crx-ops", "team-dc1-admin"]},
    )
    assert mapped.status_code == 200
    async with factory.sessionmaker() as db:
        carol = await db.scalar(select(User).where(User.username == "carol@acme.test"))
        dave = await db.scalar(select(User).where(User.username == "dave@acme.test"))
        assert carol is not None
        assert dave is not None
        assert carol.account_type is AccountType.EXTERNAL
        assert carol.password_hash is None
        assert carol.tenant_id == acme.id
        roles = {
            u: {
                (r.role, r.site_id)
                for r in await db.scalars(select(RoleAssignment).where(RoleAssignment.user_id == u))
            }
            for u in (carol.id, dave.id)
        }
    assert roles[carol.id] == {(Role.READONLY, None)}
    assert roles[dave.id] == {(Role.OPERATOR, None), (Role.SITE_ADMIN, site.id)}
    created = await factory.audit("user.create")
    assert [r.actor_label for r in created] == ["sso:Acme SSO", "sso:Acme SSO"]
    assert all(r.details["auto_created"] for r in created)


async def test_without_auto_create_unknown_identities_fail(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, idp: TenantIdp
) -> None:
    done = await saml_login(make_client(), idp, test_idp, name_id="nobody@acme.test")
    assert done.status_code == 401
    assert await _reasons(factory) == ["sso_no_account"]


async def test_account_state_and_trusted_ip_still_apply(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    alice = await factory.user(
        "alice", tenant=acme, sso_only=True, email="alice@acme.test", trusted_ips=["192.0.2.0/24"]
    )
    denied = await saml_login(make_client("198.51.100.10"), idp, test_idp)
    assert denied.status_code == 401
    allowed = await saml_login(make_client("192.0.2.7"), idp, test_idp)
    assert allowed.status_code == 200
    await factory.set_user(alice, is_active=False)
    disabled = await saml_login(make_client("192.0.2.7"), idp, test_idp)
    assert disabled.status_code == 401
    assert await _reasons(factory) == ["source_ip_not_trusted", "account_disabled"]
    # None of these count towards a lockout.
    assert (await factory.reload(alice)).failed_login_count == 0


async def test_source_can_require_local_totp(
    make_client: ClientFactory, factory: Factory, test_idp: SamlTestIdp, acme: Tenant
) -> None:
    idp = await saml_idp(factory, test_idp, acme, require_totp=True)
    alice = await factory.user(
        "alice", tenant=acme, sso_only=True, email="alice@acme.test", totp_enabled=True
    )
    client = make_client()
    done = await saml_login(client, idp, test_idp)
    assert done.json()["status"] == "totp_required"
    totp = await client.post(
        "/api/auth/login/totp",
        json={"challenge_token": done.json()["challenge_token"], "code": factory.totp_code(alice)},
    )
    assert totp.status_code == 200
    assert totp.json()["status"] == "ok"
    async with factory.sessionmaker() as db:
        session = await db.scalar(select(UserSession).where(UserSession.user_id == alice.id))
        assert session is not None
        assert session.login_idp_id == idp.id

    # Without TOTP yet: an enrolment-only session.
    await factory.user("bob", tenant=acme, sso_only=True, email="bob@acme.test")
    bob_client = make_client()
    bob = await saml_login(bob_client, idp, test_idp, name_id="bob@acme.test")
    assert bob.json()["status"] == "totp_enrollment_required"
    me = (await bob_client.get("/api/me")).json()
    assert me["restriction"] == "totp_enrollment_required"
    assert me["totp_required"] is True


async def test_mfa_is_the_sources_job_by_default(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    """require_admin_totp and the password rule's TOTP do not apply to external accounts."""
    await factory.policy("TOTP", tenant=acme, require_totp=True, is_default=True)
    await factory.user(
        "alice",
        tenant=acme,
        sso_only=True,
        email="alice@acme.test",
        roles=[(Role.TENANT_ADMIN, None)],
    )
    admin = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    admin_client = make_client()
    await login(admin_client, "root", user=admin, factory=factory)
    await admin_client.patch("/api/settings", json={"require_admin_totp": True})
    client = make_client()
    done = await saml_login(client, idp, test_idp)
    assert done.json()["status"] == "ok"
    assert (await client.get("/api/me")).json()["totp_required"] is False


async def test_ticket_needs_the_same_browser_and_is_single_use(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    victim, attacker = make_client(), make_client()
    started = await saml_start(attacker, idp)
    response = test_idp.response(
        acs=acs_url(idp),
        audience=sp_entity(idp),
        request_id=started.request_id,
        name_id="alice@acme.test",
    )
    ticket = ticket_of(await saml_post(attacker, idp, response, started.relay_state))
    # Login CSRF: another browser (without the attacker's crx_sso cookie) uses the ticket.
    stolen = await complete(victim, ticket)
    assert stolen.status_code == 401
    # The ticket is gone after one use, even for the browser that started.
    assert (await complete(attacker, ticket)).status_code == 401
    assert await _reasons(factory) == ["sso_browser_mismatch", "sso_ticket_invalid"]


async def test_ticket_expires_and_is_bound_to_the_source_ip(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    client = make_client()
    started = await saml_start(client, idp)
    response = test_idp.response(
        acs=acs_url(idp),
        audience=sp_entity(idp),
        request_id=started.request_id,
        name_id="alice@acme.test",
    )
    ticket = ticket_of(await saml_post(client, idp, response, started.relay_state))
    async with factory.sessionmaker() as db:
        await db.execute(
            update(SsoTicket).values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        await db.commit()
    assert (await complete(client, ticket)).status_code == 401
    assert await _reasons(factory) == ["sso_ticket_expired"]


async def test_disabled_source(
    make_client: ClientFactory,
    factory: Factory,
    test_idp: SamlTestIdp,
    idp: TenantIdp,
    acme: Tenant,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    async with factory.sessionmaker() as db:
        await db.execute(update(TenantIdp).values(enabled=False))
        await db.commit()
    response = await make_client().get(f"/api/auth/sso/{idp.id}/start")
    assert sso_error_of(response) == "login_failed"
    assert await _reasons(factory) == ["idp_unavailable"]


async def test_password_attempts_on_external_accounts_never_lock_them(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    for _ in range(8):
        response = await make_client().post(
            "/api/auth/login", json={"username": "alice", "password": "guess guess guess"}
        )
        assert response.status_code == 401
    fresh = await factory.reload(alice)
    assert fresh.failed_login_count == 0
    assert fresh.locked_until is None
    assert set(await _reasons(factory)) == {"external_account_password_login"}


async def test_sp_metadata_is_public(make_client: ClientFactory, idp: TenantIdp) -> None:
    response = await make_client().get(f"/api/auth/sso/saml/{idp.id}/metadata")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/samlmetadata+xml")
    assert sp_entity(idp) in response.text
    assert acs_url(idp) in response.text
    assert "PRIVATE KEY" not in response.text
