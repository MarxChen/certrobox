"""Type-specific settings of a ``tenant_idp`` row (its ``config`` JSONB) and its secrets.

Each type has a config model (stored as JSON, never secret) and a secrets model (stored in
``secrets_enc`` through the vault). Adding a type (LDAP, RADIUS) means adding a pair here and
registering it in ``CONFIG_MODELS`` / ``SECRET_MODELS``.
"""

import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.models import ProviderType, Role

Text200 = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Url = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]

SAML_NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
SAML_NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
SAML_NAMEID_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
SAML_NAMEID_FORMATS = (SAML_NAMEID_UNSPECIFIED, SAML_NAMEID_EMAIL, SAML_NAMEID_PERSISTENT)

# Roles a mapping may grant: tenant roles only (never system_admin, which needs a local account).
MAPPABLE_ROLES = (Role.TENANT_ADMIN, Role.SITE_ADMIN, Role.OPERATOR, Role.READONLY, Role.AUDITOR)


class RoleMapping(BaseModel):
    """Grant ``role`` when attribute / claim ``source`` matches ``value``.

    The same structure for every source type: a SAML attribute, an OIDC claim, later an LDAP
    group or a RADIUS attribute. Applied when an account is created on first login.
    """

    model_config = ConfigDict(extra="forbid")

    source: Text200
    match: Literal["equals", "contains"] = "equals"
    value: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    role: Role
    site_id: uuid.UUID | None = None

    @field_validator("role")
    @classmethod
    def _tenant_role(cls, role: Role) -> Role:
        if role not in MAPPABLE_ROLES:
            raise ValueError("role cannot be granted by a mapping")
        return role

    def matches(self, attributes: dict[str, list[str]]) -> bool:
        values = attributes.get(self.source, [])
        if self.match == "equals":
            return self.value in values
        return any(self.value in v for v in values)


class SamlConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # From the IdP metadata (or typed in).
    idp_entity_id: Url | None = None
    idp_sso_url: Url | None = None
    # Signing certificates (PEM); more than one while the IdP rolls its key over.
    idp_certs: list[Annotated[str, StringConstraints(max_length=20_000)]] = Field(
        default_factory=list, max_length=4
    )
    # SP signing certificate (public; its private key is in the secrets).
    sp_cert: Annotated[str, StringConstraints(max_length=20_000)] | None = None
    name_id_format: str = SAML_NAMEID_UNSPECIFIED
    # Attribute names; when email_attribute is empty an email-format NameID is used. Groups
    # are matched by the role mappings (their ``source`` is the attribute name).
    email_attribute: Text200 | None = None
    name_attribute: Text200 | None = None

    @field_validator("name_id_format")
    @classmethod
    def _known_format(cls, value: str) -> str:
        if value not in SAML_NAMEID_FORMATS:
            raise ValueError("unsupported NameID format")
        return value

    def missing(self) -> list[str]:
        fields = {
            "idp_entity_id": self.idp_entity_id,
            "idp_sso_url": self.idp_sso_url,
            "idp_certs": self.idp_certs,
            "sp_cert": self.sp_cert,
        }
        return [name for name, value in fields.items() if not value]


class OidcConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # e.g. https://accounts.google.com; discovery is {issuer}/.well-known/openid-configuration.
    issuer: Url | None = None
    client_id: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = (
        None
    )
    scopes: list[Annotated[str, StringConstraints(pattern=r"^[\x21\x23-\x5b\x5d-\x7e]+$")]] = (
        Field(default_factory=lambda: ["openid", "email", "profile"], max_length=20)
    )
    token_auth_method: Literal["client_secret_basic", "client_secret_post"] = (
        "client_secret_basic"  # noqa: S105 - a method name
    )
    name_claim: Text200 = "name"
    # Google Workspace: require the "hd" claim to equal this domain.
    hosted_domain: Text200 | None = None

    @field_validator("issuer")
    @classmethod
    def _issuer(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.rstrip("/")
        if not value.startswith(("https://", "http://")):
            raise ValueError("issuer must be an http(s) URL")
        return value

    @field_validator("scopes")
    @classmethod
    def _openid_scope(cls, value: list[str]) -> list[str]:
        if "openid" not in value:
            raise ValueError("scopes must include openid")
        return list(dict.fromkeys(value))

    def missing(self) -> list[str]:
        return [name for name in ("issuer", "client_id") if not getattr(self, name)]


class SamlSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sp_private_key: str | None = None


class OidcSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_secret: str | None = None


TypeConfig = SamlConfig | OidcConfig
TypeSecrets = SamlSecrets | OidcSecrets

CONFIG_MODELS: dict[ProviderType, type[SamlConfig] | type[OidcConfig]] = {
    ProviderType.SAML: SamlConfig,
    ProviderType.OIDC: OidcConfig,
}
SECRET_MODELS: dict[ProviderType, type[SamlSecrets] | type[OidcSecrets]] = {
    ProviderType.SAML: SamlSecrets,
    ProviderType.OIDC: OidcSecrets,
}
# Secrets that must be set before the source can be enabled.
REQUIRED_SECRETS: dict[ProviderType, tuple[str, ...]] = {
    ProviderType.SAML: ("sp_private_key",),
    ProviderType.OIDC: ("client_secret",),
}


def parse_config(kind: ProviderType, data: dict[str, Any]) -> TypeConfig:
    return CONFIG_MODELS[kind].model_validate(data)


def saml_config(data: dict[str, Any]) -> SamlConfig:
    return SamlConfig.model_validate(data)


def oidc_config(data: dict[str, Any]) -> OidcConfig:
    return OidcConfig.model_validate(data)


def parse_mappings(data: list[dict[str, Any]]) -> list[RoleMapping]:
    return [RoleMapping.model_validate(m) for m in data]


def normalize_domain(value: str) -> str:
    """Lower-case, no leading "@" or trailing dot; IDNA-encoded."""
    domain = value.strip().lstrip("@").rstrip(".").lower()
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid domain") from exc


def email_domain(email: str) -> str | None:
    if "@" not in email:
        return None
    try:
        return normalize_domain(email.rsplit("@", 1)[1])
    except ValueError:
        return None
