"""Test data factories and request helpers."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field

import pyotp
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth import totp
from app.auth.cookies import CSRF_COOKIE, CSRF_HEADER
from app.auth.mfa import seal_secret
from app.auth.passwords import hash_password
from app.models import AuditLog, Role, RoleAssignment, Site, SiteKind, Tenant, User, UserTrustedIP
from app.vault import Vault

PASSWORD = "correct horse battery"
_HASH_CACHE: dict[str, str] = {}


def _hash(password: str) -> str:
    # argon2 is deliberately slow; reuse one hash per distinct test password.
    if password not in _HASH_CACHE:
        _HASH_CACHE[password] = hash_password(password)
    return _HASH_CACHE[password]


@dataclass
class Factory:
    sessionmaker: async_sessionmaker[AsyncSession]
    vault: Vault
    totp_secrets: dict[uuid.UUID, str] = field(default_factory=dict)

    async def tenant(self, name: str) -> Tenant:
        async with self.sessionmaker() as db:
            tenant = Tenant(name=name)
            db.add(tenant)
            await db.commit()
            await db.refresh(tenant)
            return tenant

    async def site(self, tenant: Tenant, name: str, kind: SiteKind = SiteKind.DATACENTER) -> Site:
        async with self.sessionmaker() as db:
            site = Site(tenant_id=tenant.id, name=name, kind=kind)
            db.add(site)
            await db.commit()
            await db.refresh(site)
            return site

    async def user(
        self,
        username: str,
        *,
        tenant: Tenant | None = None,
        roles: Sequence[tuple[Role, Site | None]] = (),
        password: str = PASSWORD,
        trusted_ips: Sequence[str] = (),
        totp_enabled: bool = False,
        can_edit_own_trusted_ips: bool = False,
        must_change_password: bool = False,
    ) -> User:
        async with self.sessionmaker() as db:
            user = User(
                username=username,
                tenant_id=tenant.id if tenant else None,
                password_hash=_hash(password),
                can_edit_own_trusted_ips=can_edit_own_trusted_ips,
                must_change_password=must_change_password,
            )
            db.add(user)
            await db.flush()
            for role, site in roles:
                db.add(
                    RoleAssignment(
                        user_id=user.id,
                        role=role,
                        tenant_id=user.tenant_id,
                        site_id=site.id if site else None,
                    )
                )
            for network in trusted_ips:
                db.add(UserTrustedIP(user_id=user.id, network=network))
            if totp_enabled:
                secret = totp.new_secret()
                user.totp_secret_enc = seal_secret(self.vault, user.id, secret, pending=False)
                user.totp_enabled = True
                self.totp_secrets[user.id] = secret
            await db.commit()
            await db.refresh(user)
            return user

    async def reload(self, user: User) -> User:
        async with self.sessionmaker() as db:
            fresh = await db.get(User, user.id)
            assert fresh is not None
            return fresh

    async def by_username(self, username: str) -> User:
        async with self.sessionmaker() as db:
            user = await db.scalar(select(User).where(User.username == username))
            assert user is not None
            return user

    async def audit(self, action: str | None = None) -> list[AuditLog]:
        async with self.sessionmaker() as db:
            query = select(AuditLog).order_by(AuditLog.id)
            if action is not None:
                query = query.where(AuditLog.action == action)
            return list(await db.scalars(query))

    def totp_code(self, user: User, step_offset: int = 0) -> str:
        """Code for the current step (+offset, within the accepted window of ±1)."""
        secret = self.totp_secrets[user.id]
        return pyotp.TOTP(secret).generate_otp(totp.current_step() + step_offset)


async def login(
    client: AsyncClient,
    username: str,
    password: str = PASSWORD,
    *,
    factory: Factory | None = None,
    user: User | None = None,
) -> Response:
    """Log in (completing TOTP when required) and arm the client with the CSRF header."""
    response = await client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    if response.json()["status"] == "totp_required":
        assert factory is not None, "TOTP account needs factory and user"
        assert user is not None, "TOTP account needs factory and user"
        response = await client.post(
            "/api/auth/login/totp",
            json={
                "challenge_token": response.json()["challenge_token"],
                "code": factory.totp_code(user),
            },
        )
        assert response.status_code == 200, response.text
    arm_csrf(client)
    return response


def arm_csrf(client: AsyncClient) -> None:
    token = client.cookies.get(CSRF_COOKIE)
    if token:
        client.headers[CSRF_HEADER] = token
