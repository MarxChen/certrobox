"""OpenID Connect relying party: Authorization Code + PKCE (S256), ID Token validation.

Network calls (discovery, JWKS, token) are made by the worker (``app.egress``); this module is
pure: it builds the authorization URL and validates an ID Token against cached documents.

ID Token checks: signature (RS256 / PS256 / ES256 only, never "none" or HMAC, intersected with
what the provider advertises), ``iss`` exactly the configured issuer, ``aud`` contains the
client ID (and ``azp`` equals it when present or when there are several audiences), ``exp`` /
``iat`` with 60 s leeway, ``nonce`` from the login state, ``email_verified`` true, and the
Google Workspace ``hd`` claim when configured.
"""

import base64
import hashlib
import hmac
import secrets
from typing import Any
from urllib.parse import urlencode

import jwt

from app.sso.config import OidcConfig
from app.sso.identity import ExternalIdentity, flatten_claims

ALLOWED_ALGORITHMS = ("RS256", "PS256", "ES256")
LEEWAY_SECONDS = 60


class OidcError(Exception):
    """Validation failed; ``reason`` is an audit code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class UnknownKeyError(OidcError):
    """The token's key ID is not in the cached JWKS (the caller refetches it once)."""

    def __init__(self) -> None:
        super().__init__("oidc_unknown_key")


def new_pkce() -> tuple[str, str]:
    """(code_verifier, S256 code_challenge) per RFC 7636."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def authorization_url(
    discovery: dict[str, Any],
    config: OidcConfig,
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    login_hint: str | None,
) -> str:
    endpoint = discovery.get("authorization_endpoint")
    if not isinstance(endpoint, str) or not endpoint:
        raise OidcError("oidc_discovery_invalid")
    params = {
        "response_type": "code",
        "client_id": config.client_id or "",
        "redirect_uri": redirect_uri,
        "scope": " ".join(config.scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if login_hint:
        params["login_hint"] = login_hint
    if config.hosted_domain:
        params["hd"] = config.hosted_domain
    separator = "&" if "?" in endpoint else "?"
    return f"{endpoint}{separator}{urlencode(params)}"


def check_discovery(document: dict[str, Any], config: OidcConfig, allow_http: bool) -> None:
    """The discovery document belongs to the configured issuer and has what we need."""
    if document.get("issuer") != config.issuer:
        raise OidcError("oidc_issuer_mismatch")
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        value = document.get(name)
        if not isinstance(value, str) or not value.startswith(
            ("https://", "http://") if allow_http else ("https://",)
        ):
            raise OidcError("oidc_discovery_invalid")


def _algorithms(discovery: dict[str, Any]) -> list[str]:
    advertised = discovery.get("id_token_signing_alg_values_supported") or ["RS256"]
    return [a for a in ALLOWED_ALGORITHMS if a in advertised]


def _key_for(token: str, jwks: dict[str, Any], algorithms: list[str]) -> tuple[Any, str]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise OidcError("oidc_invalid_token") from None
    alg = header.get("alg")
    if alg not in algorithms:
        raise OidcError("oidc_algorithm_not_allowed")
    try:
        keyset = jwt.PyJWKSet.from_dict(jwks)
    except jwt.PyJWKSetError:
        raise UnknownKeyError from None
    kid = header.get("kid")
    candidates = [k for k in keyset.keys if kid is None or k.key_id == kid]
    if kid is None and len(candidates) != 1:
        raise OidcError("oidc_invalid_token")
    if not candidates:
        raise UnknownKeyError
    return candidates[0].key, str(alg)


def _true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


def validate_id_token(
    id_token: str,
    *,
    discovery: dict[str, Any],
    jwks: dict[str, Any],
    config: OidcConfig,
    nonce: str,
) -> ExternalIdentity:
    key, alg = _key_for(id_token, jwks, _algorithms(discovery))
    try:
        claims: dict[str, Any] = jwt.decode(
            id_token,
            key=key,
            algorithms=[alg],
            audience=config.client_id,
            issuer=config.issuer,
            leeway=LEEWAY_SECONDS,
            options={"require": ["iss", "aud", "sub", "exp", "iat"]},
        )
    except jwt.InvalidAudienceError:
        raise OidcError("oidc_aud_mismatch") from None
    except jwt.InvalidIssuerError:
        raise OidcError("oidc_iss_mismatch") from None
    except jwt.ExpiredSignatureError:
        raise OidcError("oidc_expired") from None
    except (jwt.ImmatureSignatureError, jwt.InvalidIssuedAtError):
        raise OidcError("oidc_not_yet_valid") from None
    except jwt.InvalidSignatureError:
        raise OidcError("oidc_invalid_signature") from None
    except jwt.MissingRequiredClaimError:
        raise OidcError("oidc_missing_claim") from None
    except jwt.InvalidTokenError:
        raise OidcError("oidc_invalid_token") from None

    aud = claims.get("aud")
    azp = claims.get("azp")
    several_audiences = isinstance(aud, list) and len(aud) > 1
    if (several_audiences or azp is not None) and azp != config.client_id:
        raise OidcError("oidc_azp_mismatch")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
        raise OidcError("oidc_nonce_mismatch")
    email = claims.get("email")
    if not isinstance(email, str) or not email:
        raise OidcError("oidc_no_email")
    if not _true(claims.get("email_verified")):
        raise OidcError("oidc_email_unverified")
    if config.hosted_domain and claims.get("hd") != config.hosted_domain:
        raise OidcError("oidc_hosted_domain_mismatch")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise OidcError("oidc_missing_claim")
    name = claims.get(config.name_claim)
    # Token metadata is not useful for role mappings.
    attributes = flatten_claims(
        {k: v for k, v in claims.items() if k not in {"nonce", "at_hash", "c_hash"}}
    )
    return ExternalIdentity(
        subject=subject[:1024],
        email=email[:320],
        display_name=name[:200] if isinstance(name, str) and name else None,
        attributes=attributes,
    )
