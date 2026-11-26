"""Primary authentication providers (local now; SAML / OIDC in M1c).

A provider only answers "who is this and did their primary credential check out?". Everything
after that (account state, trusted IP, TOTP policy, session, audit) is shared and lives in
``app.auth.login_flow`` so every provider gets identical rules.
"""

from dataclasses import dataclass
from typing import Protocol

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
    # False for SSO: the IdP handles MFA unless the tenant also requires local TOTP (M1c).
    local_totp_applies: bool = True
    # Local password only: rules of the effective policy the (correct) password breaks, as
    # codes. The provider checks the plaintext itself; the plaintext never leaves it.
    password_violations: tuple[str, ...] = ()


class PrimaryAuthProvider(Protocol):
    provider_type: str

    async def authenticate(self, db: AsyncSession) -> PrimaryAuthOutcome: ...
