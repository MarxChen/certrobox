"""Primary authentication by an external source (SAML / OIDC now; LDAP / RADIUS later).

The protocol layer has already verified the identity; this provider only maps it to an
account, the same way for every source type:

1. a binding ``(source, subject)`` exists → its account;
2. otherwise the first login binds by email: an *external* account in the source's tenant (or
   among platform accounts for a system-level source) with that email;
3. otherwise, when the source allows it, an external account is created, with roles from the
   role mappings (or the source's default role);
4. on every login the asserted email's domain must belong to the source, so tenant A's
   source can never assert an identity of tenant B.

The rest (account state, trusted IP, TOTP, session, audit) is ``app.auth.login_flow``.
"""

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.auth.providers.base import PrimaryAuthOutcome
from app.auth.rbac import AssignmentScopeError, validate_assignment_scope
from app.auth.sessions import utcnow
from app.core.context import RequestContext
from app.models import (
    AccountType,
    AuditResult,
    Role,
    RoleAssignment,
    Site,
    TenantIdp,
    TenantIdpDomain,
    User,
    UserIdentity,
)
from app.sso.config import email_domain, parse_mappings
from app.sso.identity import ExternalIdentity

ACTION_IDENTITY_BIND = "user_identity.create"
ACTION_AUTO_CREATE = "user.create"
MAX_USERNAME = 150


def audit_details(idp: TenantIdp, subject: str | None) -> dict[str, Any]:
    details: dict[str, Any] = {"idp_id": str(idp.id), "idp_name": idp.name}
    if subject:
        details["subject"] = subject[:256]
    return details


async def idp_domains(db: AsyncSession, idp_id: uuid.UUID) -> set[str]:
    rows = await db.scalars(select(TenantIdpDomain.domain).where(TenantIdpDomain.idp_id == idp_id))
    return {d.lower() for d in rows}


@dataclass
class ExternalSourceProvider:
    idp: TenantIdp
    identity: ExternalIdentity
    ctx: RequestContext

    @property
    def provider_type(self) -> str:
        return self.idp.type.value

    def _outcome(
        self, user: User | None, *, ok: bool, reason: str | None = None
    ) -> PrimaryAuthOutcome:
        idp = self.idp
        return PrimaryAuthOutcome(
            provider_type=self.provider_type,
            attempted_identity=f"{idp.name}:{self.identity.subject}"[:200],
            user=user,
            credential_ok=ok,
            failure_detail=None if ok else reason,
            local_totp_applies=idp.require_totp,
            count_failure=False,
            idp_id=idp.id,
            idp_requires_totp=idp.require_totp,
            unknown_user_reason=reason or "sso_no_account",
            audit_tenant_id=idp.tenant_id,
            audit_details=audit_details(idp, self.identity.subject),
        )

    async def authenticate(self, db: AsyncSession) -> PrimaryAuthOutcome:
        idp, identity = self.idp, self.identity
        if not idp.enabled:
            return self._outcome(None, ok=False, reason="idp_disabled")
        email = (identity.email or "").strip().lower()
        # The source's email domains only gate auto-creation (docs/decisions.md「多 IdP 導向
        # 規則」): accounts already bound, or created beforehand by an administrator in the
        # source's own customer (e.g. on a public mail domain such as gmail.com, which can never
        # be a source's domain), sign in whatever their domain. Other customers' accounts are
        # never reached: matching is limited to the source's customer, and a DB trigger
        # rejects any cross-customer binding.

        binding = await db.scalar(
            select(UserIdentity).where(
                UserIdentity.provider_id == idp.id, UserIdentity.subject == identity.subject
            )
        )
        if binding is not None:
            user = await db.get(User, binding.user_id)
            if email:
                binding.email = email
            binding.last_login_at = utcnow()
            return self._outcome(user, ok=True)

        if not email:
            return self._outcome(None, ok=False, reason="sso_email_missing")
        user = await db.scalar(
            select(User).where(
                User.tenant_id.is_not_distinct_from(idp.tenant_id),
                User.email == email,
            )
        )
        if user is not None:
            if user.account_type is not AccountType.EXTERNAL:
                return self._outcome(None, ok=False, reason="sso_email_is_local_account")
            bound = await db.scalar(
                select(UserIdentity.id).where(
                    UserIdentity.user_id == user.id, UserIdentity.provider_id == idp.id
                )
            )
            if bound is not None:
                # Bound to another subject of this source: never re-bind silently.
                return self._outcome(None, ok=False, reason="sso_account_bound_to_other_subject")
            await self._bind(db, user, email)
            return self._outcome(user, ok=True)

        if not idp.auto_create or idp.tenant_id is None:
            return self._outcome(None, ok=False, reason="sso_no_account")
        domain = email_domain(email)
        if domain is None or domain not in await idp_domains(db, idp.id):
            return self._outcome(None, ok=False, reason="sso_email_domain_not_allowed")
        created = await self._create(db, email)
        if created is None:
            return self._outcome(None, ok=False, reason="sso_auto_create_username_taken")
        return self._outcome(created, ok=True)

    async def _bind(self, db: AsyncSession, user: User, email: str) -> None:
        db.add(
            UserIdentity(
                user_id=user.id,
                provider_type=self.idp.type,
                provider_id=self.idp.id,
                subject=self.identity.subject,
                email=email,
                last_login_at=utcnow(),
            )
        )
        await db.flush()
        await Auditor(self.ctx).record(
            db,
            ACTION_IDENTITY_BIND,
            AuditResult.SUCCESS,
            actor=user,
            object_type="user",
            object_id=user.id,
            details={**audit_details(self.idp, self.identity.subject), "email": email},
        )

    async def _roles(self, db: AsyncSession) -> list[tuple[Role, uuid.UUID | None]]:
        idp = self.idp
        roles: list[tuple[Role, uuid.UUID | None]] = []
        for mapping in parse_mappings(idp.role_mappings):
            if not mapping.matches(self.identity.attributes):
                continue
            site_tenant: uuid.UUID | None = None
            if mapping.site_id is not None:
                site = await db.get(Site, mapping.site_id)
                site_tenant = site.tenant_id if site else None
            try:
                validate_assignment_scope(mapping.role, idp.tenant_id, mapping.site_id, site_tenant)
            except AssignmentScopeError:
                continue  # e.g. the site was deleted since the mapping was saved
            if (mapping.role, mapping.site_id) not in roles:
                roles.append((mapping.role, mapping.site_id))
        return roles or [(Role(idp.default_role), None)]

    async def _create(self, db: AsyncSession, email: str) -> User | None:
        idp, identity = self.idp, self.identity
        username = email[:MAX_USERNAME]
        if await db.scalar(select(User.id).where(User.username == username)):
            return None
        user = User(
            tenant_id=idp.tenant_id,
            account_type=AccountType.EXTERNAL,
            username=username,
            email=email,
            display_name=identity.display_name,
            password_hash=None,
        )
        db.add(user)
        await db.flush()
        roles = await self._roles(db)
        for role, site_id in roles:
            db.add(
                RoleAssignment(
                    user_id=user.id, role=role, tenant_id=user.tenant_id, site_id=site_id
                )
            )
        await db.flush()
        await db.refresh(user)
        await Auditor(self.ctx).record(
            db,
            ACTION_AUTO_CREATE,
            AuditResult.SUCCESS,
            actor_label=f"sso:{idp.name}"[:200],
            tenant_id=idp.tenant_id,
            object_type="user",
            object_id=user.id,
            details={
                **audit_details(idp, identity.subject),
                "username": username,
                "account_type": AccountType.EXTERNAL.value,
                "auto_created": True,
                "roles": [
                    {"role": r.value, "site_id": None if s is None else str(s)} for r, s in roles
                ],
            },
        )
        await self._bind(db, user, email)
        return user
