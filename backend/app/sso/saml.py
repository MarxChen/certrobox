"""SAML 2.0 service provider (python3-saml, which signs and verifies with xmlsec).

Strict validation of every response: the Assertion must be signed by one of the configured IdP
certificates; Audience, Destination, Issuer, time window (``ALLOWED_CLOCK_DRIFT``, 300 s) and
InResponseTo are checked; deprecated algorithms are rejected. python3-saml lets a response
without InResponseTo through, so ``validate_response`` requires it to equal the request ID
itself (only SP-initiated logins are accepted). Replay is handled by the caller
(``saml_assertion_seen``).
"""

import base64
import datetime as dt
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.errors import OneLogin_Saml2_Error, OneLogin_Saml2_ValidationError
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from onelogin.saml2.response import OneLogin_Saml2_Response
from onelogin.saml2.settings import OneLogin_Saml2_Settings

from app.core.config import Settings
from app.sso.config import SAML_NAMEID_EMAIL, SamlConfig
from app.sso.identity import ExternalIdentity
from app.sso.urls import RequestParts, request_parts, saml_acs_url, saml_entity_id

SP_KEY_BITS = 3072
SP_CERT_YEARS = 5
CLOCK_DRIFT_SECONDS = OneLogin_Saml2_Constants.ALLOWED_CLOCK_DRIFT
# Attribute names commonly carrying the email when it is not in the NameID.
EMAIL_ATTRIBUTES = (
    "email",
    "mail",
    "emailAddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
)
NAME_ATTRIBUTES = (
    "displayName",
    "name",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "urn:oid:2.16.840.1.113730.3.1.241",
)

V = OneLogin_Saml2_ValidationError
_REASONS: dict[int, str] = {
    V.WRONG_AUDIENCE: "saml_audience_mismatch",
    V.WRONG_DESTINATION: "saml_destination_mismatch",
    V.EMPTY_DESTINATION: "saml_destination_mismatch",
    V.ASSERTION_EXPIRED: "saml_expired",
    V.RESPONSE_EXPIRED: "saml_expired",
    V.SESSION_EXPIRED: "saml_expired",
    V.ASSERTION_TOO_EARLY: "saml_not_yet_valid",
    V.WRONG_INRESPONSETO: "saml_in_response_to_mismatch",
    V.WRONG_ISSUER: "saml_issuer_mismatch",
    V.ISSUER_MULTIPLE_IN_RESPONSE: "saml_issuer_mismatch",
    V.ISSUER_NOT_FOUND_IN_ASSERTION: "saml_issuer_mismatch",
    V.STATUS_CODE_IS_NOT_SUCCESS: "saml_status_not_success",
    V.DEPRECATED_SIGNATURE_METHOD: "saml_deprecated_algorithm",
    V.DEPRECATED_DIGEST_METHOD: "saml_deprecated_algorithm",
    V.NO_NAMEID: "saml_no_subject",
    V.EMPTY_NAMEID: "saml_no_subject",
    V.WRONG_SUBJECTCONFIRMATION: "saml_subject_confirmation_invalid",
    V.MISSING_CONDITIONS: "saml_invalid_response",
}
_SIGNATURE_CODES = {
    V.INVALID_SIGNATURE,
    V.NO_SIGNED_ASSERTION,
    V.NO_SIGNATURE_FOUND,
    V.NO_SIGNED_MESSAGE,
    V.WRONG_SIGNED_ELEMENT,
    V.ID_NOT_FOUND_IN_SIGNED_ELEMENT,
    V.DUPLICATED_ID_IN_SIGNED_ELEMENTS,
    V.INVALID_SIGNED_ELEMENT,
    V.DUPLICATED_REFERENCE_IN_SIGNED_ELEMENTS,
    V.UNEXPECTED_SIGNED_ELEMENTS,
    V.WRONG_NUMBER_OF_SIGNATURES_IN_RESPONSE,
    V.WRONG_NUMBER_OF_SIGNATURES_IN_ASSERTION,
    V.WRONG_NUMBER_OF_SIGNATURES,
}


class SamlError(Exception):
    """Validation failed; ``reason`` is an audit code (never the library's message)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class SpKeyPair:
    cert_pem: str
    key_pem: str
    not_after: dt.datetime


def generate_sp_keypair(idp_id: uuid.UUID) -> SpKeyPair:
    """New SP signing key and self-signed certificate (published in the SP metadata)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=SP_KEY_BITS)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"CertRoboX SP {idp_id}")])
    now = dt.datetime.now(dt.UTC)
    not_after = now + dt.timedelta(days=365 * SP_CERT_YEARS)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return SpKeyPair(
        cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
        key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        not_after=cert.not_valid_after_utc,
    )


def normalize_cert(value: str) -> str:
    """PEM certificate from PEM or bare base64 DER (as in metadata). Raises ValueError."""
    text = value.strip()
    if "-----BEGIN" in text:
        cert = x509.load_pem_x509_certificate(text.encode())
    else:
        der = base64.b64decode("".join(text.split()), validate=True)
        cert = x509.load_der_x509_certificate(der)
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_not_after(pem: str) -> dt.datetime:
    return x509.load_pem_x509_certificate(pem.encode()).not_valid_after_utc


@dataclass(frozen=True)
class IdpMetadata:
    entity_id: str
    sso_url: str
    certs: list[str]


def parse_idp_metadata(xml: str) -> IdpMetadata:
    """Entity ID, HTTP-Redirect SSO URL and signing certificates from IdP metadata XML.

    The parser does not resolve entities or fetch anything. Raises ValueError.
    """
    try:
        data: dict[str, Any] = OneLogin_Saml2_IdPMetadataParser.parse(xml)
    except Exception as exc:  # the library raises assorted lxml / own errors
        raise ValueError("invalid_idp_metadata") from exc
    idp = data.get("idp") or {}
    entity_id = idp.get("entityId")
    sso_url = (idp.get("singleSignOnService") or {}).get("url")
    raw: list[str] = []
    if idp.get("x509cert"):
        raw.append(idp["x509cert"])
    raw.extend((idp.get("x509certMulti") or {}).get("signing", []))
    if not entity_id or not sso_url or not raw:
        raise ValueError("invalid_idp_metadata")
    try:
        certs = list(dict.fromkeys(normalize_cert(c) for c in raw))
    except ValueError as exc:
        raise ValueError("invalid_idp_metadata") from exc
    return IdpMetadata(entity_id=entity_id, sso_url=sso_url, certs=certs[:4])


def _security() -> dict[str, Any]:
    return {
        "authnRequestsSigned": True,
        "wantAssertionsSigned": True,
        "wantMessagesSigned": False,
        "wantNameId": True,
        "wantAttributeStatement": False,
        "requestedAuthnContext": False,
        "rejectDeprecatedAlgorithm": True,
        "allowRepeatAttributeName": True,
        "signatureAlgorithm": OneLogin_Saml2_Constants.RSA_SHA256,
        "digestAlgorithm": OneLogin_Saml2_Constants.SHA256,
        "metadataValidUntil": None,
        "metadataCacheDuration": None,
    }


def _sp(
    settings: Settings, idp_id: uuid.UUID, config: SamlConfig, key: str | None
) -> dict[str, Any]:
    return {
        "entityId": saml_entity_id(settings, idp_id),
        "assertionConsumerService": {
            "url": saml_acs_url(settings, idp_id),
            "binding": OneLogin_Saml2_Constants.BINDING_HTTP_POST,
        },
        "NameIDFormat": config.name_id_format,
        "x509cert": config.sp_cert or "",
        "privateKey": key or "",
    }


def build_settings(
    settings: Settings, idp_id: uuid.UUID, config: SamlConfig, sp_key: str
) -> dict[str, Any]:
    idp: dict[str, Any] = {
        "entityId": config.idp_entity_id,
        "singleSignOnService": {
            "url": config.idp_sso_url,
            "binding": OneLogin_Saml2_Constants.BINDING_HTTP_REDIRECT,
        },
        "x509certMulti": {"signing": list(config.idp_certs)},
    }
    return {
        "strict": True,
        "debug": False,
        "sp": _sp(settings, idp_id, config, sp_key),
        "idp": idp,
        "security": _security(),
    }


def sp_metadata(settings: Settings, idp_id: uuid.UUID, config: SamlConfig, sp_key: str) -> str:
    """SP metadata XML (entity ID, ACS, signing certificate). Public.

    python3-saml insists on the key whenever requests are signed; it is not part of the output.
    """
    data = {
        "strict": True,
        "sp": _sp(settings, idp_id, config, sp_key),
        "security": _security(),
    }
    saml_settings = OneLogin_Saml2_Settings(data, sp_validation_only=True)
    metadata: bytes | str = saml_settings.get_sp_metadata()
    return metadata.decode() if isinstance(metadata, bytes) else metadata


def _request_data(parts: RequestParts, post: dict[str, str] | None = None) -> dict[str, Any]:
    return {
        "https": "on" if parts.https else "off",
        "http_host": parts.host,
        "server_port": str(parts.port),
        "script_name": parts.path,
        "get_data": {},
        "post_data": post or {},
    }


def authn_request_url(
    settings: Settings, idp_id: uuid.UUID, config: SamlConfig, sp_key: str, relay_state: str
) -> tuple[str, str]:
    """Signed HTTP-Redirect AuthnRequest URL and the request ID (for InResponseTo)."""
    parts = request_parts(saml_acs_url(settings, idp_id))
    auth = OneLogin_Saml2_Auth(
        _request_data(parts), old_settings=build_settings(settings, idp_id, config, sp_key)
    )
    url: str = auth.login(return_to=relay_state)
    return url, str(auth.get_last_request_id())


@dataclass(frozen=True)
class SamlAssertion:
    identity: ExternalIdentity
    assertion_id: str
    # Until when the assertion could be replayed (replay records are kept that long).
    expires_at: dt.datetime


def _first(attributes: dict[str, list[str]], names: tuple[str, ...]) -> str | None:
    for name in names:
        values = attributes.get(name)
        if values and values[0]:
            return values[0]
    return None


def validate_response(
    settings: Settings,
    idp_id: uuid.UUID,
    config: SamlConfig,
    sp_key: str,
    saml_response: str,
    request_id: str,
) -> SamlAssertion:
    """Verify a base64 SAMLResponse posted to the ACS. Raises SamlError(reason)."""
    parts = request_parts(saml_acs_url(settings, idp_id))
    request_data = _request_data(parts, {"SAMLResponse": saml_response})
    saml_settings = OneLogin_Saml2_Settings(build_settings(settings, idp_id, config, sp_key))
    try:
        response = OneLogin_Saml2_Response(saml_settings, saml_response)
        response.is_valid(request_data, request_id, raise_exceptions=True)
        in_response_to = response.get_in_response_to()
        if in_response_to != request_id:
            raise SamlError("saml_in_response_to_mismatch")
        subject = response.get_nameid()
        nameid_format = response.get_nameid_format()
        attributes: dict[str, list[str]] = {
            str(k): [str(v) for v in (vals or [])]
            for k, vals in (response.get_attributes() or {}).items()
        }
        assertion_id = response.get_assertion_id()
        not_on_or_after = response.get_assertion_not_on_or_after()
    except SamlError:
        raise
    except OneLogin_Saml2_ValidationError as exc:
        code = exc.code
        if code in _SIGNATURE_CODES:
            raise SamlError("saml_invalid_signature") from None
        raise SamlError(_REASONS.get(code, "saml_invalid_response")) from None
    except (OneLogin_Saml2_Error, ValueError, TypeError, KeyError, AttributeError, SyntaxError):
        # malformed base64 / XML and the like
        raise SamlError("saml_invalid_response") from None
    if not subject or not assertion_id:
        raise SamlError("saml_no_subject")

    if config.email_attribute:
        email = _first(attributes, (config.email_attribute,))
    else:
        email = subject if nameid_format == SAML_NAMEID_EMAIL or "@" in subject else None
        email = email or _first(attributes, EMAIL_ATTRIBUTES)
    names = (config.name_attribute,) if config.name_attribute else NAME_ATTRIBUTES
    now = dt.datetime.now(dt.UTC)
    expires = (
        dt.datetime.fromtimestamp(int(not_on_or_after), dt.UTC)
        if not_on_or_after
        else now + dt.timedelta(hours=1)
    ) + dt.timedelta(seconds=CLOCK_DRIFT_SECONDS)
    return SamlAssertion(
        identity=ExternalIdentity(
            subject=subject,
            email=email,
            display_name=(_first(attributes, names) or "")[:200] or None,
            attributes=attributes,
        ),
        assertion_id=str(assertion_id)[:256],
        expires_at=max(expires, now + dt.timedelta(seconds=CLOCK_DRIFT_SECONDS)),
    )
