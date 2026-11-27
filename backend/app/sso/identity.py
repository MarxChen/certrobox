"""A verified external identity, as handed from the callback to the login completion."""

from typing import Any

from pydantic import BaseModel, Field


class ExternalIdentity(BaseModel):
    # SAML NameID / OIDC sub: the stable key an account is bound by.
    subject: str = Field(min_length=1, max_length=1024)
    email: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=200)
    # Attribute / claim name -> values, for role mappings (never secrets).
    attributes: dict[str, list[str]] = Field(default_factory=dict)


def flatten_claims(claims: dict[str, Any], *, limit: int = 100) -> dict[str, list[str]]:
    """Scalar and list-of-scalar claims as string lists; nested objects are skipped."""
    out: dict[str, list[str]] = {}
    scalar = bool | int | float | str
    for key, value in list(claims.items())[:limit]:
        if isinstance(value, scalar):
            out[str(key)] = [str(value).lower() if isinstance(value, bool) else str(value)]
        elif isinstance(value, list) and all(isinstance(v, scalar) for v in value):
            out[str(key)] = [str(v) for v in value[:200]]
    return out
