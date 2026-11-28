"""Local username + password provider. Always performs exactly one argon2 verification."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.password_policy import check_password
from app.auth.passwords import hash_password, needs_rehash, verify_password
from app.auth.providers.base import PrimaryAuthOutcome
from app.models import User
from app.services.passwords import effective_policy, is_local

PROVIDER_LOCAL = "local"
MAX_USERNAME_LENGTH = 150


@dataclass
class LocalPasswordProvider:
    username: str
    password: str
    provider_type: str = PROVIDER_LOCAL

    async def authenticate(self, db: AsyncSession) -> PrimaryAuthOutcome:
        username = self.username.strip()[:MAX_USERNAME_LENGTH]
        user = await db.scalar(select(User).where(User.username == username)) if username else None
        # Verify even for unknown / disabled / locked accounts or untrusted sources, so timing
        # does not reveal which check failed.
        ok = verify_password(user.password_hash if user else None, self.password)
        violations: tuple[str, ...] = ()
        if ok and user is not None and user.password_hash:
            if needs_rehash(user.password_hash):
                user.password_hash = hash_password(self.password)
            # Does the current password still meet the effective policy (e.g. after the system
            # default was tightened)? Only the violation codes leave this method; history is
            # not checked (the current password is always in it).
            eff = await effective_policy(db, user)
            violations = tuple(check_password(eff.rules, self.password, user.username))
        external = user is not None and not is_local(user)
        return PrimaryAuthOutcome(
            provider_type=self.provider_type,
            attempted_identity=username or "(empty)",
            user=user,
            credential_ok=ok,
            failure_detail=(
                None
                if ok
                else "external_account_password_login"
                if external
                else "invalid_password"
            ),
            password_violations=violations,
            # Nobody can lock an external account by typing passwords for it.
            count_failure=not external,
        )
