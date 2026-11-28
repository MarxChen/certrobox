"""Primary authentication providers: local password, and external sources (SAML / OIDC; LDAP /
RADIUS later).

A provider only answers "who is this and did their primary credential check out?". Everything
after that (account state, trusted IP, TOTP policy, session, audit) is shared and lives in
``app.auth.login_flow`` so every provider gets identical rules.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import User


@dataclass(frozen=True)
class PrimaryAuthOutcome:
    provider_type: str
    # Label for the audit log: attempted username, or IdP name + subject for SSO.
    attempted_identity: str
    user: User | None
    credential_ok: bool
    # Provider-specific failure code for the audit log (never shown to the client).
    failure_detail: str | None = None
    # False for external sources: the source handles MFA unless it also requires local TOTP.
    local_totp_applies: bool = True
    # Local password only: rules of the effective policy the (correct) password breaks, as
    # codes. The provider checks the plaintext itself; the plaintext never leaves it.
    password_violations: tuple[str, ...] = ()
    # A failed check counts towards the lockout (not when it says nothing about the account's
    # credential, e.g. a password typed for an external account).
    count_failure: bool = True
    # External source of this login, and whether it asks for local TOTP on top.
    idp_id: uuid.UUID | None = None
    idp_requires_totp: bool = False
    # Audit reason when no account was found (external sources say why, e.g. not bound).
    unknown_user_reason: str = "unknown_user"
    # Tenant of the audit record when no account was found (the external source's tenant).
    audit_tenant_id: uuid.UUID | None = None
    # Extra audit details (source name, external identifier); never secrets.
    audit_details: dict[str, Any] = field(default_factory=dict)


class PrimaryAuthProvider(Protocol):
    provider_type: str

    async def authenticate(self, db: AsyncSession) -> PrimaryAuthOutcome: ...
