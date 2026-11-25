"""Local username + password provider. Always performs exactly one argon2 verification."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.passwords import hash_password, needs_rehash, verify_password
from app.auth.providers.base import PrimaryAuthOutcome
from app.models import User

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
        if ok and user is not None and user.password_hash and needs_rehash(user.password_hash):
            user.password_hash = hash_password(self.password)
        return PrimaryAuthOutcome(
            provider_type=self.provider_type,
            attempted_identity=username or "(empty)",
            user=user,
            credential_ok=ok,
            failure_detail=None if ok else "invalid_password",
        )
