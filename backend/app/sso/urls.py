"""Addresses the external source must know, built from ``CRX_PUBLIC_BASE_URL``.

The API runs behind nginx with ``--no-proxy-headers``, so the request URL is never used: the
SAML Destination check and the OIDC redirect URI must match what the IdP was told.
"""

import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.config import Settings
from app.models import ProviderType

SSO_PREFIX = "/api/auth/sso"


def saml_entity_id(settings: Settings, idp_id: uuid.UUID) -> str:
    return f"{settings.public_base_url}{SSO_PREFIX}/saml/{idp_id}/metadata"


def saml_acs_url(settings: Settings, idp_id: uuid.UUID) -> str:
    return f"{settings.public_base_url}{SSO_PREFIX}/saml/{idp_id}/acs"


def oidc_redirect_uri(settings: Settings, idp_id: uuid.UUID) -> str:
    return f"{settings.public_base_url}{SSO_PREFIX}/oidc/{idp_id}/callback"


def login_url(settings: Settings, path: str) -> str:
    return f"{settings.public_base_url}{path}"


@dataclass(frozen=True)
class RequestParts:
    """What python3-saml needs to rebuild "the current URL" (for the Destination check)."""

    https: bool
    host: str
    port: int
    path: str


def request_parts(url: str) -> RequestParts:
    parsed = urlsplit(url)
    https = parsed.scheme == "https"
    return RequestParts(
        https=https,
        host=parsed.hostname or "",
        port=parsed.port or (443 if https else 80),
        path=parsed.path,
    )


@dataclass(frozen=True)
class RedirectUrls:
    """Shown on the settings page: what to enter at the IdP."""

    entity_id: str | None = None
    acs_url: str | None = None
    metadata_url: str | None = None
    redirect_uri: str | None = None


def redirect_urls(settings: Settings, kind: ProviderType, idp_id: uuid.UUID) -> RedirectUrls:
    if kind is ProviderType.SAML:
        entity = saml_entity_id(settings, idp_id)
        return RedirectUrls(
            entity_id=entity, acs_url=saml_acs_url(settings, idp_id), metadata_url=entity
        )
    return RedirectUrls(redirect_uri=oidc_redirect_uri(settings, idp_id))
