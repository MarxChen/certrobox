"""OIDC login end to end: Authorization Code + PKCE, the token exchange and the discovery /
JWKS fetches go through the (in-process) worker, respx plays the provider."""

import base64
import hashlib
from collections.abc import Iterator
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from app.egress.client import InlineEgressClient
from app.models import IdpMetadataCache, Role, RoleAssignment, Tenant, TenantIdp, UserIdentity
from tests.conftest import ClientFactory
from tests.helpers import Factory, login
from tests.sso_fixtures import OidcTestIdp
from tests.sso_helpers import (
    CLIENT_SECRET,
    OidcMock,
    complete,
    oidc_idp,
    oidc_login,
    oidc_start,
    op_url,
    sso_error_of,
    ticket_of,
)


@pytest.fixture
def op() -> OidcTestIdp:
    return OidcTestIdp()


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def provider(op: OidcTestIdp, router: respx.MockRouter) -> OidcMock:
    return OidcMock(op, router).install()


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def idp(factory: Factory, op: OidcTestIdp, acme: Tenant) -> TenantIdp:
    return await oidc_idp(factory, op, acme)


async def _reasons(factory: Factory) -> list[str | None]:
    return [r.reason for r in await factory.audit("auth.login") if r.result == "failure"]


async def test_login_with_pkce(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    client = make_client()
    params = await oidc_start(client, idp, provider)
    assert params["code_challenge_method"] == "S256"
    assert params["redirect_uri"] == f"https://crx.test/api/auth/sso/oidc/{idp.id}/callback"
    assert params["scope"] == "openid email profile"
    callback = await client.get(
        f"/api/auth/sso/oidc/{idp.id}/callback", params={"code": "c1", "state": params["state"]}
    )
    done = await complete(client, ticket_of(callback))
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "ok"
    assert (await client.get("/api/me")).json()["username"] == "alice"

    # PKCE: the verifier sent in the token request hashes to the challenge.
    assert provider.token_requests is not None
    [token_request] = provider.token_requests
    form = parse_qs(token_request.content.decode())
    verifier = form["code_verifier"][0]
    digest = hashlib.sha256(verifier.encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == params["code_challenge"]
    assert form["code"] == ["c1"]
    assert form["grant_type"] == ["authorization_code"]
    # client_secret_basic, with the Host / SNI of the provider (connection pinned to its IP).
    expected = base64.b64encode(f"{provider.op.client_id}:{CLIENT_SECRET}".encode()).decode()
    assert token_request.headers["authorization"] == f"Basic {expected}"
    assert token_request.headers["host"] == "op.example.test"
    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(UserIdentity).where(UserIdentity.user_id == alice.id))
        assert binding is not None
        assert binding.subject == "sub-123"


async def test_pre_created_gmail_account_binds_then_signs_in_by_subject(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, acme: Tenant, op: OidcTestIdp
) -> None:
    """A customer's Google source; the user's address is on gmail.com, a public mail domain no
    source may own, so an administrator created the account beforehand."""
    idp = await oidc_idp(factory, op, acme, name="Acme Google", auto_create=True)
    amy = await factory.user("amy", tenant=acme, sso_only=True, email="amy@gmail.com")
    provider.id_token_kw = {"sub": "google-amy", "email": "amy@gmail.com"}
    client = make_client()
    done = await oidc_login(client, idp, provider)
    assert done.status_code == 200, done.text
    assert (await client.get("/api/me")).json()["username"] == "amy"
    async with factory.sessionmaker() as db:
        binding = await db.scalar(select(UserIdentity).where(UserIdentity.user_id == amy.id))
        assert binding is not None
        assert binding.subject == "google-amy"
    # Later: found by the subject.
    again = await oidc_login(make_client(), idp, provider)
    assert again.status_code == 200, again.text
    assert len(await factory.audit("user_identity.create")) == 1

    # Someone else on gmail.com is not created, even with auto-creation on.
    provider.id_token_kw = {"sub": "google-eve", "email": "eve@gmail.com"}
    refused = await oidc_login(make_client(), idp, provider)
    assert refused.status_code == 401
    assert await _reasons(factory) == ["sso_email_domain_not_allowed"]
    assert len(await factory.audit("user.create")) == 0


@pytest.mark.parametrize(
    ("id_token_kw", "reason"),
    [
        ({"overrides": {"iss": "https://evil.test"}}, "oidc_iss_mismatch"),
        ({"overrides": {"aud": "someone-else"}}, "oidc_aud_mismatch"),
        ({"overrides": {"exp": 1000, "iat": 900}}, "oidc_expired"),
        ({"overrides": {"nonce": "not-the-nonce"}}, "oidc_nonce_mismatch"),
        ({"email_verified": False}, "oidc_email_unverified"),
        ({"overrides": {"azp": "other-client", "aud": ["crx-client", "x"]}}, "oidc_azp_mismatch"),
        ({"alg": "HS256", "key": "x" * 32}, "oidc_algorithm_not_allowed"),
        ({"key": rsa.generate_private_key(65537, 2048)}, "oidc_invalid_signature"),
    ],
)
async def test_invalid_id_tokens(
    make_client: ClientFactory,
    factory: Factory,
    provider: OidcMock,
    idp: TenantIdp,
    acme: Tenant,
    id_token_kw: dict[str, object],
    reason: str,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    provider.id_token_kw = id_token_kw
    result = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(result) == "login_failed"
    assert await _reasons(factory) == [reason]


async def test_alg_none_is_rejected(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    def unsigned(request: httpx.Request) -> httpx.Response:
        token = jwt.encode({"sub": "x", "nonce": provider.nonce}, None, algorithm="none")
        return httpx.Response(200, json={"id_token": token})

    provider.router.post(op_url(provider.op, "/token")).mock(side_effect=unsigned)
    result = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(result) == "login_failed"
    assert await _reasons(factory) == ["oidc_algorithm_not_allowed"]


async def test_state_is_checked(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    client = make_client()
    await oidc_start(client, idp, provider)
    response = await client.get(
        f"/api/auth/sso/oidc/{idp.id}/callback", params={"code": "c", "state": "forged"}
    )
    assert sso_error_of(response) == "login_failed"
    assert await _reasons(factory) == ["sso_state_invalid"]


async def test_mix_up_issuer_parameter_is_checked(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    result = await oidc_login(
        make_client(), idp, provider, callback_params={"iss": "https://evil.test"}
    )
    assert sso_error_of(result) == "login_failed"
    assert await _reasons(factory) == ["oidc_iss_mismatch"]


async def test_provider_error_response(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    result = await oidc_login(
        make_client(), idp, provider, callback_params={"error": "access_denied"}
    )
    assert sso_error_of(result) == "login_failed"
    assert await _reasons(factory) == ["oidc_error_response"]


async def test_unknown_key_refetches_jwks_once(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp, acme: Tenant
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    first = await oidc_login(make_client(), idp, provider)
    assert first.status_code == 200
    # The provider rotates to a new key: the cached JWKS no longer has it.
    new_key = rsa.generate_private_key(65537, 2048)
    # (respx keeps one route per pattern, so its count includes the first login's fetch.)
    jwks_route = provider.router.get(op_url(provider.op, "/jwks")).mock(
        return_value=httpx.Response(200, json=provider.op.jwks(("k2", new_key)))
    )
    before = jwks_route.call_count
    provider.id_token_kw = {"kid": "k2", "key": new_key}
    second = await oidc_login(make_client(), idp, provider)
    assert second.status_code == 200, second.text
    assert jwks_route.call_count == before + 1
    # Another unknown key within a minute does not hit the provider again.
    provider.id_token_kw = {"kid": "k3", "key": rsa.generate_private_key(65537, 2048)}
    third = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(third) == "login_failed"
    assert jwks_route.call_count == before + 1
    assert (await _reasons(factory))[-1] == "oidc_unknown_key"


async def test_documents_are_cached(
    make_client: ClientFactory,
    factory: Factory,
    provider: OidcMock,
    idp: TenantIdp,
    acme: Tenant,
    egress: InlineEgressClient,
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    for _ in range(3):
        assert (await oidc_login(make_client(), idp, provider)).status_code == 200
    purposes = [c["purpose"] for c in egress.calls]
    assert purposes.count("oidc_discovery") == 1
    assert purposes.count("oidc_jwks") == 1
    assert purposes.count("oidc_token") == 3
    async with factory.sessionmaker() as db:
        cached = await db.scalar(
            select(IdpMetadataCache).where(IdpMetadataCache.kind == "oidc_discovery")
        )
        assert cached is not None
        assert 3500 <= (cached.expires_at - cached.fetched_at).total_seconds() <= 3700


async def test_timeouts_are_shown_and_audited(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    provider.router.post(op_url(provider.op, "/token")).mock(
        side_effect=httpx.ConnectTimeout("slow")
    )
    result = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(result) == "sso_idp_timeout"
    assert await _reasons(factory) == ["sso_idp_timeout"]


async def test_unreachable_discovery_at_start(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    provider.router.get(op_url(provider.op, "/.well-known/openid-configuration")).mock(
        side_effect=httpx.ConnectError("refused")
    )
    response = await make_client().get(f"/api/auth/sso/{idp.id}/start")
    assert sso_error_of(response) == "sso_idp_unreachable"
    assert await _reasons(factory) == ["sso_idp_unreachable"]


async def test_rejected_code_is_a_login_failure(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp
) -> None:
    provider.router.post(op_url(provider.op, "/token")).mock(
        return_value=httpx.Response(400, json={"error": "invalid_grant"})
    )
    result = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(result) == "login_failed"
    assert await _reasons(factory) == ["oidc_token_rejected"]


async def test_google_hosted_domain(
    make_client: ClientFactory, factory: Factory, op: OidcTestIdp, provider: OidcMock, acme: Tenant
) -> None:
    idp = await oidc_idp(factory, op, acme, hosted_domain="acme.test", name="Google")
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    client = make_client()
    params = await oidc_start(client, idp, provider)
    assert "hd=acme.test" in str(httpx.QueryParams(params))
    provider.id_token_kw = {"overrides": {"hd": "acme.test"}}
    ok = await oidc_login(make_client(), idp, provider)
    assert ok.status_code == 200
    provider.id_token_kw = {"overrides": {"hd": "personal.test"}}
    bad = await oidc_login(make_client(), idp, provider)
    assert sso_error_of(bad) == "login_failed"
    assert await _reasons(factory) == ["oidc_hosted_domain_mismatch"]


async def test_external_accounts_cannot_hold_system_admin(factory: Factory) -> None:
    """Also enforced by a DB trigger (system administrators always keep local login)."""
    ext = await factory.user("ext", sso_only=True, email="ext@crx.test")
    async with factory.sessionmaker() as db:
        db.add(RoleAssignment(user_id=ext.id, role=Role.SYSTEM_ADMIN, tenant_id=None))
        with pytest.raises(DBAPIError, match="system_admin requires a local account"):
            await db.commit()


async def test_disabling_a_source_ends_its_sessions(
    make_client: ClientFactory, factory: Factory, provider: OidcMock, idp: TenantIdp, acme: Tenant
) -> None:
    await factory.user("alice", tenant=acme, sso_only=True, email="alice@acme.test")
    admin = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    assert (await oidc_login(client, idp, provider)).status_code == 200
    assert (await client.get("/api/me")).status_code == 200

    admin_client = make_client()
    await login(admin_client, "root", user=admin, factory=factory)
    off = await admin_client.patch(f"/api/identity-providers/{idp.id}", json={"enabled": False})
    assert off.status_code == 200, off.text
    assert (await client.get("/api/me")).status_code == 401
    [record] = await factory.audit("idp.update")
    assert record.details["sessions_revoked"] == 1
    async with factory.sessionmaker() as db:
        cached = list(await db.scalars(select(IdpMetadataCache)))
    assert {c.kind for c in cached} == {"oidc_discovery", "jwks"}
