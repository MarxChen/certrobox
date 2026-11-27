"""Helpers for SSO tests: sources created directly in the DB, and full round trips."""

import base64
import json
import uuid
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import respx
from httpx import AsyncClient, Response

from app.models import ProviderType, Tenant, TenantIdp, TenantIdpDomain
from app.sso.config import OidcConfig, OidcSecrets, SamlConfig, SamlSecrets
from app.sso.saml import generate_sp_keypair, parse_idp_metadata
from app.sso.secrets import seal_secrets
from tests.conftest import EGRESS_TEST_IP, PUBLIC_BASE_URL
from tests.helpers import Factory, arm_csrf
from tests.sso_fixtures import OidcTestIdp, SamlTestIdp

CLIENT_SECRET = "oidc-client-secret-value-for-tests"  # noqa: S105 - test value


async def create_idp(
    factory: Factory,
    kind: ProviderType,
    *,
    config: dict[str, Any],
    secrets: SamlSecrets | OidcSecrets,
    tenant: Tenant | None = None,
    name: str = "Acme SSO",
    domains: Sequence[str] = ("acme.test",),
    enabled: bool = True,
    auto_create: bool = False,
    require_totp: bool = False,
    default_role: str = "readonly",
    role_mappings: Sequence[dict[str, Any]] = (),
) -> TenantIdp:
    async with factory.sessionmaker() as db:
        idp = TenantIdp(
            tenant_id=tenant.id if tenant else None,
            type=kind,
            name=name,
            enabled=enabled,
            config=config,
            secrets_set=[],
            auto_create=auto_create,
            require_totp=require_totp,
            default_role=default_role,
            role_mappings=list(role_mappings),
        )
        db.add(idp)
        await db.flush()
        seal_secrets(factory.vault, idp, secrets)
        for domain in domains:
            db.add(TenantIdpDomain(domain=domain, idp_id=idp.id))
        await db.commit()
        await db.refresh(idp)
        return idp


async def saml_idp(
    factory: Factory, test_idp: SamlTestIdp, tenant: Tenant | None = None, **kw: Any
) -> TenantIdp:
    meta = parse_idp_metadata(test_idp.metadata_xml())
    # The certificate's CN normally names the source; any key pair works for the tests.
    pair = generate_sp_keypair(uuid.uuid4())
    config = SamlConfig(
        idp_entity_id=meta.entity_id,
        idp_sso_url=meta.sso_url,
        idp_certs=meta.certs,
        sp_cert=pair.cert_pem,
    ).model_dump(mode="json")
    return await create_idp(
        factory,
        ProviderType.SAML,
        config=config,
        secrets=SamlSecrets(sp_private_key=pair.key_pem),
        tenant=tenant,
        **kw,
    )


async def oidc_idp(
    factory: Factory,
    op: OidcTestIdp,
    tenant: Tenant | None = None,
    *,
    hosted_domain: str | None = None,
    **kw: Any,
) -> TenantIdp:
    config = OidcConfig(
        issuer=op.issuer, client_id=op.client_id, hosted_domain=hosted_domain
    ).model_dump(mode="json")
    kw.setdefault("name", "Acme OIDC")
    return await create_idp(
        factory,
        ProviderType.OIDC,
        config=config,
        secrets=OidcSecrets(client_secret=CLIENT_SECRET),
        tenant=tenant,
        **kw,
    )


# --- SAML round trip ---------------------------------------------------------------------


def acs_url(idp: TenantIdp) -> str:
    return f"{PUBLIC_BASE_URL}/api/auth/sso/saml/{idp.id}/acs"


def sp_entity(idp: TenantIdp) -> str:
    return f"{PUBLIC_BASE_URL}/api/auth/sso/saml/{idp.id}/metadata"


@dataclass(frozen=True)
class SamlStart:
    request_id: str
    relay_state: str


async def saml_start(client: AsyncClient, idp: TenantIdp, **params: str) -> SamlStart:
    response = await client.get(f"/api/auth/sso/{idp.id}/start", params=params)
    assert response.status_code == 302, response.text
    query = parse_qs(urlsplit(response.headers["location"]).query)
    request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    request_id = request.split(' ID="', 1)[1].split('"', 1)[0]
    return SamlStart(request_id, query["RelayState"][0])


async def saml_post(
    client: AsyncClient, idp: TenantIdp, saml_response: str, relay_state: str
) -> Response:
    form = httpx.QueryParams({"SAMLResponse": saml_response, "RelayState": relay_state})
    return await client.post(
        f"/api/auth/sso/saml/{idp.id}/acs",
        content=str(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )


def ticket_of(response: Response) -> str:
    assert response.status_code == 303, response.text
    location = response.headers["location"]
    assert location.startswith(f"{PUBLIC_BASE_URL}/login/sso#ticket="), location
    return location.split("#ticket=", 1)[1]


def sso_error_of(response: Response) -> str:
    assert response.status_code == 303, response.text
    location = response.headers["location"]
    assert location.startswith(f"{PUBLIC_BASE_URL}/login?sso_error="), location
    return location.split("sso_error=", 1)[1]


async def complete(client: AsyncClient, ticket: str) -> Response:
    response = await client.post("/api/auth/sso/complete", json={"ticket": ticket})
    if response.status_code == 200:
        arm_csrf(client)
    return response


async def saml_login(
    client: AsyncClient,
    idp: TenantIdp,
    test_idp: SamlTestIdp,
    *,
    name_id: str = "alice@acme.test",
    **response_kw: Any,
) -> Response:
    """Full round trip; returns the ACS response when it fails, else the completion."""
    started = await saml_start(client, idp)
    args: dict[str, Any] = {
        "acs": acs_url(idp),
        "audience": sp_entity(idp),
        "request_id": started.request_id,
        "name_id": name_id,
        **response_kw,
    }
    saml_response = test_idp.response(**args)
    acs = await saml_post(client, idp, saml_response, started.relay_state)
    if acs.status_code != 303 or "#ticket=" not in acs.headers.get("location", ""):
        return acs
    return await complete(client, ticket_of(acs))


# --- OIDC round trip ---------------------------------------------------------------------


def op_url(op: OidcTestIdp, path: str) -> str:
    """The pinned address the worker connects to for ``op`` (see conftest.fake_resolver)."""
    return f"https://{EGRESS_TEST_IP}{path}"


@dataclass
class OidcMock:
    """respx routes of a test OP; ``id_token_kw`` shapes the next ID Token."""

    op: OidcTestIdp
    router: respx.MockRouter
    nonce: str = ""
    id_token_kw: dict[str, Any] | None = None
    token_requests: list[httpx.Request] | None = None

    def install(self) -> "OidcMock":
        self.token_requests = []
        self.router.get(op_url(self.op, "/.well-known/openid-configuration")).mock(
            return_value=httpx.Response(
                200, json=self.op.discovery, headers={"Cache-Control": "max-age=3600"}
            )
        )
        self.router.get(op_url(self.op, "/jwks")).mock(
            return_value=httpx.Response(200, json=self.op.jwks())
        )
        self.router.post(op_url(self.op, "/token")).mock(side_effect=self._token)
        return self

    def _token(self, request: httpx.Request) -> httpx.Response:
        assert self.token_requests is not None
        self.token_requests.append(request)
        token = self.op.id_token(nonce=self.nonce, **(self.id_token_kw or {}))
        body = {"access_token": "at-not-returned", "id_token": token, "token_type": "Bearer"}
        return httpx.Response(200, json=body)


async def oidc_start(client: AsyncClient, idp: TenantIdp, mock: OidcMock) -> dict[str, str]:
    response = await client.get(f"/api/auth/sso/{idp.id}/start")
    assert response.status_code == 302, response.text
    params = {k: v[0] for k, v in parse_qs(urlsplit(response.headers["location"]).query).items()}
    mock.nonce = params["nonce"]
    return params


async def oidc_login(
    client: AsyncClient,
    idp: TenantIdp,
    mock: OidcMock,
    *,
    callback_params: dict[str, str] | None = None,
) -> Response:
    params = await oidc_start(client, idp, mock)
    query = {"code": "auth-code-1", "state": params["state"], **(callback_params or {})}
    callback = await client.get(f"/api/auth/sso/oidc/{idp.id}/callback", params=query)
    if "#ticket=" not in callback.headers.get("location", ""):
        return callback
    return await complete(client, ticket_of(callback))


def json_of(response: Response) -> Any:
    return json.loads(response.text)
