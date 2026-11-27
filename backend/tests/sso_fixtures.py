"""Test identity providers. Keys are generated when the tests run; none are committed.

``SamlTestIdp`` builds SAML responses signed with xmlsec (via python3-saml), so the SP side is
verified exactly as in production. ``OidcTestIdp`` signs ID tokens with PyJWT and serves its
discovery document and JWKS through respx.
"""

import base64
import datetime as dt
import json
import uuid
from dataclasses import dataclass, field
from typing import Any
from xml.sax.saxutils import escape, quoteattr

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.utils import OneLogin_Saml2_Utils


def _keypair(cn: str) -> tuple[str, str, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key_pem, key


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cert_body(pem: str) -> str:
    return "".join(line for line in pem.splitlines() if "-----" not in line)


EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
NS = (
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
)


@dataclass
class SamlTestIdp:
    entity_id: str = "https://idp.example.test/saml"
    sso_url: str = "https://idp.example.test/saml/sso"
    cert_pem: str = ""
    key_pem: str = ""

    def __post_init__(self) -> None:
        if not self.cert_pem:
            self.cert_pem, self.key_pem, _ = _keypair("Test IdP")

    def metadata_xml(self) -> str:
        return f"""<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID={quoteattr(self.entity_id)}>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{_cert_body(self.cert_pem)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
        Location={quoteattr(self.sso_url)}/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"""

    def assertion(
        self,
        *,
        acs: str,
        audience: str,
        request_id: str | None,
        name_id: str,
        attributes: dict[str, list[str]] | None = None,
        issuer: str | None = None,
        assertion_id: str | None = None,
        not_before: dt.datetime | None = None,
        not_on_or_after: dt.datetime | None = None,
        sign: bool = True,
        sign_with: tuple[str, str] | None = None,
    ) -> str:
        now = dt.datetime.now(dt.UTC)
        nb = not_before or now - dt.timedelta(minutes=1)
        nooa = not_on_or_after or now + dt.timedelta(minutes=5)
        irt = f" InResponseTo={quoteattr(request_id)}" if request_id else ""
        attrs = "".join(
            f'<saml:Attribute Name={quoteattr(k)}>'
            + "".join(f"<saml:AttributeValue>{escape(v)}</saml:AttributeValue>" for v in vals)
            + "</saml:Attribute>"
            for k, vals in (attributes or {}).items()
        )
        statement = f"<saml:AttributeStatement>{attrs}</saml:AttributeStatement>" if attrs else ""
        xml = (
            f'<saml:Assertion {NS} ID={quoteattr(assertion_id or "_a" + uuid.uuid4().hex)}'
            f' Version="2.0" IssueInstant="{_iso(now)}">'
            f"<saml:Issuer>{escape(issuer or self.entity_id)}</saml:Issuer>"
            f'<saml:Subject><saml:NameID Format="{EMAIL_FORMAT}">{escape(name_id)}</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            f'<saml:SubjectConfirmationData NotOnOrAfter="{_iso(nooa)}"'
            f" Recipient={quoteattr(acs)}{irt}/>"
            "</saml:SubjectConfirmation></saml:Subject>"
            f'<saml:Conditions NotBefore="{_iso(nb)}" NotOnOrAfter="{_iso(nooa)}">'
            f"<saml:AudienceRestriction><saml:Audience>{escape(audience)}</saml:Audience>"
            "</saml:AudienceRestriction></saml:Conditions>"
            f'<saml:AuthnStatement AuthnInstant="{_iso(now)}" SessionIndex="_s1">'
            "<saml:AuthnContext><saml:AuthnContextClassRef>"
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
            "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
            f"{statement}</saml:Assertion>"
        )
        if not sign:
            return xml
        cert, key = sign_with or (self.cert_pem, self.key_pem)
        signed = OneLogin_Saml2_Utils.add_sign(
            xml,
            key,
            cert,
            sign_algorithm=OneLogin_Saml2_Constants.RSA_SHA256,
            digest_algorithm=OneLogin_Saml2_Constants.SHA256,
        )
        text = signed.decode() if isinstance(signed, bytes) else str(signed)
        return text.split("?>", 1)[1] if text.startswith("<?xml") else text

    def response(
        self,
        *,
        acs: str,
        audience: str,
        request_id: str | None,
        name_id: str,
        destination: str | None = None,
        assertion: str | None = None,
        status: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
        **assertion_args: Any,
    ) -> str:
        """Base64 SAMLResponse (signed assertion, unsigned response, as most IdPs send)."""
        now = dt.datetime.now(dt.UTC)
        body = assertion or self.assertion(
            acs=acs, audience=audience, request_id=request_id, name_id=name_id, **assertion_args
        )
        irt = f" InResponseTo={quoteattr(request_id)}" if request_id else ""
        xml = (
            f'<samlp:Response {NS} ID="_r{uuid.uuid4().hex}" Version="2.0"'
            f' IssueInstant="{_iso(now)}" Destination={quoteattr(destination or acs)}{irt}>'
            f"<saml:Issuer>{escape(self.entity_id)}</saml:Issuer>"
            f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>'
            f"{body}</samlp:Response>"
        )
        return base64.b64encode(xml.encode()).decode()


def other_keypair() -> tuple[str, str]:
    cert, key, _ = _keypair("Attacker")
    return cert, key


@dataclass
class OidcTestIdp:
    issuer: str = "https://op.example.test"
    client_id: str = "crx-client"
    kid: str = "k1"
    key: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )

    @property
    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
        }

    def jwks(self, *keys: tuple[str, rsa.RSAPrivateKey]) -> dict[str, Any]:
        entries = []
        for kid, key in keys or ((self.kid, self.key),):
            jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
            jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
            entries.append(jwk)
        return {"keys": entries}

    def id_token(
        self,
        *,
        nonce: str,
        sub: str = "sub-123",
        email: str = "alice@acme.test",
        email_verified: Any = True,
        overrides: dict[str, Any] | None = None,
        drop: tuple[str, ...] = (),
        alg: str = "RS256",
        kid: str | None = None,
        key: Any = None,
    ) -> str:
        now = int(dt.datetime.now(dt.UTC).timestamp())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": sub,
            "email": email,
            "email_verified": email_verified,
            "name": "Alice Example",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        }
        claims.update(overrides or {})
        for name in drop:
            claims.pop(name, None)
        signing_key = key if key is not None else self.key
        headers = {"kid": kid or self.kid}
        return jwt.encode(claims, signing_key, algorithm=alg, headers=headers)
