"""Account management: users (create / copy / unlock), role assignments, password / TOTP reset,
trusted IP lists.

Visibility uses ``user.read`` on the account's tenant (platform accounts: platform scope only);
anything outside it is 404. Changes that alter what an account can do (disable, password reset,
role change, TOTP reset) revoke all of that account's sessions.
"""

import asyncio
import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    DB,
    Ctx,
    CurrentPrincipal,
    conflict,
    forbidden,
    not_found,
    password_rejected,
    unprocessable,
)
from app.api.policy_views import describe_effective
from app.api.routes.password_policies import assignable_policy
from app.api.routes.tenants import load_tenant
from app.api.schemas import (
    EffectivePasswordPolicy,
    PasswordResetRequest,
    PasswordResetResponse,
    RoleAssignmentCreate,
    RoleAssignmentOut,
    TrustedIPList,
    TrustedIPOut,
    TrustedIPReplace,
    UserCreate,
    UserCreated,
    UserIdentityOut,
    UserListItem,
    UserOut,
    UserPolicyAssign,
    UserUpdate,
)
from app.audit.auditor import ActionRecord, Auditor
from app.auth.password_policy import generate_password
from app.auth.passwords import hash_password
from app.auth.principal import Principal
from app.auth.rbac import AssignmentScopeError, Permission, validate_assignment_scope
from app.auth.sessions import revoke_user_sessions
from app.auth.trusted_ip import load_entries, load_networks
from app.models import (
    AccountType,
    Role,
    RoleAssignment,
    Site,
    TenantIdp,
    User,
    UserIdentity,
    UserTrustedIP,
)
from app.services.admins import LastSystemAdminError, ensure_not_last_system_admin
from app.services.passwords import (
    PasswordPolicyError,
    check_new_password,
    effective_policy,
    is_local,
    record_history,
    resolve_policy,
    set_password,
    store_password,
)
from app.services.system_settings import load_settings
from app.services.trusted_ips import can_edit_trusted_ips, replace_trusted_ips

router = APIRouter(prefix="/api/users", tags=["users"])
P = Permission


async def load_user(
    db: AsyncSession, principal: Principal, user_id: uuid.UUID, rec: ActionRecord | None = None
) -> User:
    """404 unless the caller can see the account (``user.read``) or it is the caller."""
    user = await db.get(User, user_id)
    if user is None or (
        user.id != principal.user_id and not principal.can_tenant(P.USER_READ, user.tenant_id)
    ):
        raise not_found()
    if rec is not None:
        rec.tenant_id = user.tenant_id
    return user


async def load_managed_user(
    db: AsyncSession, principal: Principal, user_id: uuid.UUID, rec: ActionRecord
) -> User:
    user = await load_user(db, principal, user_id, rec)
    if not principal.can_tenant(P.USER_MANAGE, user.tenant_id):
        raise forbidden()
    return user


async def _email_taken(
    db: AsyncSession, tenant_id: uuid.UUID | None, email: str, exclude: uuid.UUID | None = None
) -> bool:
    """Emails are unique within a tenant, and among platform accounts."""
    query = select(User.id).where(
        User.email == email, User.tenant_id.is_not_distinct_from(tenant_id)
    )
    if exclude is not None:
        query = query.where(User.id != exclude)
    return await db.scalar(query) is not None


async def _guard_last_admin(db: AsyncSession, user: User) -> None:
    try:
        await ensure_not_last_system_admin(db, user.id)
    except LastSystemAdminError:
        raise conflict("last_system_admin") from None


@router.get("", response_model=list[UserListItem])
async def list_users(
    principal: CurrentPrincipal,
    db: DB,
    tenant_id: uuid.UUID | None = None,
    # Only platform accounts (tenant NULL); visible to platform scope only.
    platform: bool = False,
    # Substring of username, display name or email.
    q: Annotated[str | None, Query(max_length=200)] = None,
    is_active: bool | None = None,
) -> list[UserListItem]:
    query = select(User).where(principal.tenant_filter(P.USER_READ, User.tenant_id))
    if tenant_id is not None:
        query = query.where(User.tenant_id == tenant_id)
    if platform:
        query = query.where(User.tenant_id.is_(None))
    if q:
        query = query.where(
            or_(
                User.username.icontains(q, autoescape=True),
                User.display_name.icontains(q, autoescape=True),
                User.email.icontains(q, autoescape=True),
            )
        )
    if is_active is not None:
        query = query.where(User.is_active.is_(is_active))
    users = list(await db.scalars(query.order_by(User.username)))
    roles: dict[uuid.UUID, list[RoleAssignment]] = {u.id: [] for u in users}
    if users:
        # Assignments always carry the account's own tenant, so they are as visible as it is.
        for assignment in await db.scalars(
            select(RoleAssignment)
            .where(RoleAssignment.user_id.in_(roles))
            .order_by(RoleAssignment.created_at)
        ):
            roles[assignment.user_id].append(assignment)
    return [
        UserListItem.model_validate(u).model_copy(
            update={"roles": [RoleAssignmentOut.model_validate(r) for r in roles[u.id]]}
        )
        for u in users
    ]


def _create_details(body: UserCreate) -> dict[str, object]:
    """Audit details of a creation: never the password. Keys containing "password" are masked
    by the audit log, hence "generated" and "policy_id"."""
    return {
        "username": body.username,
        "account_type": body.account_type.value,
        "tenant_id": None if body.tenant_id is None else str(body.tenant_id),
        "display_name": body.display_name,
        "email": body.email,
        "can_edit_own_trusted_ips": body.can_edit_own_trusted_ips,
        "policy_id": None if body.password_policy_id is None else str(body.password_policy_id),
        "generated": body.generate_password,
        "roles": [r.model_dump(mode="json") for r in body.roles],
        "copied_from": None if body.copied_from is None else str(body.copied_from),
        "copy_trusted_ips": body.copy_trusted_ips,
    }


async def _copy_source(db: AsyncSession, principal: Principal, body: UserCreate) -> User | None:
    """The account being copied: visible to the caller (404 otherwise) and in the same tenant
    as the new one, so neither it nor its roles can be carried into another tenant."""
    if body.copied_from is None:
        return None
    source = await load_user(db, principal, body.copied_from)
    if source.tenant_id != body.tenant_id:
        raise unprocessable("copy_tenant_mismatch")
    if body.copy_trusted_ips and not principal.can_tenant(P.TRUSTED_IP_MANAGE, body.tenant_id):
        raise forbidden()
    return source


@router.post("", response_model=UserCreated, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate, principal: CurrentPrincipal, response: Response, db: DB, ctx: Ctx
) -> UserCreated:
    """Create an account, optionally with roles and a copy of another account's trusted IPs.

    A generated initial password is returned once in this response and nowhere else.
    """
    response.headers["Cache-Control"] = "no-store"
    async with Auditor(ctx, principal).action(db, "user.create", object_type="user") as rec:
        rec.tenant_id = body.tenant_id
        rec.details = _create_details(body)
        if body.tenant_id is not None:
            await load_tenant(db, principal, body.tenant_id)
        if not principal.can_tenant(P.USER_MANAGE, body.tenant_id):
            raise forbidden()
        source = await _copy_source(db, principal, body)
        external = body.account_type is AccountType.EXTERNAL
        if external and any(r.role is Role.SYSTEM_ADMIN for r in body.roles):
            raise unprocessable("system_admin_requires_local")
        policy = await assignable_policy(db, principal, body.tenant_id, body.password_policy_id)
        eff = await resolve_policy(db, body.tenant_id, policy.id if policy else None)
        password: str | None = None
        if external:
            pass  # signs in through an external source; no local password
        elif body.generate_password:
            password = generate_password(eff.rules, body.username)
        elif body.password is not None:  # always, per UserCreate
            password = body.password
        else:
            raise unprocessable("password_required")
        if password is not None:
            violations = await check_new_password(db, eff.rules, password, body.username)
            if violations:
                rec.details["violations"] = violations
                raise password_rejected(violations)
        if await db.scalar(select(User.id).where(User.username == body.username)):
            raise conflict("username_taken")
        if body.email and await _email_taken(db, body.tenant_id, body.email):
            raise conflict("email_taken")
        user = User(
            tenant_id=body.tenant_id,
            account_type=body.account_type,
            username=body.username,
            email=body.email,
            display_name=body.display_name,
            password_policy_id=policy.id if policy else None,
            can_edit_own_trusted_ips=body.can_edit_own_trusted_ips,
            must_change_password=not external,
        )
        if password is not None:
            store_password(user, await asyncio.to_thread(hash_password, password))
        db.add(user)
        await db.flush()
        if password is not None:
            await record_history(db, user, eff.rules.history_count)
        if source is not None and body.copy_trusted_ips:
            copied = await load_entries(db, source.id)
            for entry in copied:
                db.add(
                    UserTrustedIP(
                        user_id=user.id,
                        network=entry.network,
                        note=entry.note,
                        created_by=principal.user_id,
                    )
                )
            await db.flush()
            rec.details["trusted_ips"] = [str(e.network) for e in copied]
        for role in body.roles:
            db.add(await _new_assignment(db, principal, user, role))
            await db.flush()
        await db.refresh(user)
        rec.object_id = user.id
    created = UserCreated.model_validate(user)
    if body.generate_password and password is not None:
        created.generated_password = password
    return created


@router.get("/{user_id}", response_model=UserOut)
async def get_user(user_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> User:
    return await load_user(db, principal, user_id)


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID, body: UserUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> User:
    async with Auditor(ctx, principal).action(
        db, "user.update", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        updates = body.model_dump(exclude_unset=True)
        new_email = updates.get("email")
        if new_email and await _email_taken(db, user.tenant_id, new_email, exclude=user.id):
            raise conflict("email_taken")
        if updates.get("is_active") is False and user.is_active:
            if user.id == principal.user_id:
                raise conflict("cannot_disable_self")
            await _guard_last_admin(db, user)
            await revoke_user_sessions(db, user.id, "account_disabled")
        changes: dict[str, dict[str, object]] = {}
        for key, value in updates.items():
            old = getattr(user, key)
            if old != value:
                changes[key] = {"old": old, "new": value}
                setattr(user, key, value)
        rec.details = {"changes": changes}
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(user_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    async with Auditor(ctx, principal).action(
        db, "user.delete", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        if user.id == principal.user_id:
            raise conflict("cannot_delete_self")
        await _guard_last_admin(db, user)
        rec.details = {"username": user.username}
        await db.delete(user)


@router.post("/{user_id}/password", response_model=PasswordResetResponse)
async def reset_password(
    user_id: uuid.UUID,
    body: PasswordResetRequest,
    principal: CurrentPrincipal,
    response: Response,
    db: DB,
    ctx: Ctx,
) -> PasswordResetResponse:
    """Set a new password (typed, or generated under the account's policy).

    A generated password is returned once in this response and nowhere else: it is not stored
    in plain form, logged, or written to the audit log (details record only that it was
    generated). Every session of the account is revoked either way.
    """
    response.headers["Cache-Control"] = "no-store"
    async with Auditor(ctx, principal).action(
        db, "user.password_reset", object_type="user", object_id=user_id
    ) as rec:
        # Keys containing "password" are masked by the audit log; hence "require_change".
        rec.details = {"generated": body.generate, "require_change": body.require_password_change}
        user = await load_managed_user(db, principal, user_id, rec)
        if not is_local(user):
            raise conflict("no_local_password")
        eff = await effective_policy(db, user)
        rec.details["policy_id"] = str(eff.policy.id)
        if body.generate:
            password = generate_password(eff.rules, user.username)
        elif body.new_password is not None:  # always, per PasswordResetRequest
            password = body.new_password
        else:
            raise unprocessable("password_required")
        try:
            await set_password(db, user, password, eff)
        except PasswordPolicyError as exc:
            rec.details["violations"] = exc.violations
            raise password_rejected(exc.violations) from None
        user.must_change_password = body.require_password_change
        user.failed_login_count = 0
        user.locked_until = None
        await revoke_user_sessions(db, user.id, "password_reset")
    return PasswordResetResponse(generated_password=password if body.generate else None)


@router.get("/{user_id}/password-policy", response_model=EffectivePasswordPolicy)
async def user_password_policy(
    user_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> EffectivePasswordPolicy:
    return await describe_effective(db, await load_user(db, principal, user_id))


@router.put("/{user_id}/password-policy", response_model=EffectivePasswordPolicy)
async def assign_password_policy(
    user_id: uuid.UUID, body: UserPolicyAssign, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> EffectivePasswordPolicy:
    async with Auditor(ctx, principal).action(
        db, "user.password_policy_assign", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        rec.details = {
            "old": None if user.password_policy_id is None else str(user.password_policy_id),
            "new": None if body.policy_id is None else str(body.policy_id),
            "require_change": body.require_password_change,
        }
        policy = await assignable_policy(db, principal, user.tenant_id, body.policy_id)
        user.password_policy_id = policy.id if policy else None
        if body.require_password_change and is_local(user):
            user.must_change_password = True
    return await describe_effective(db, user)


@router.post("/{user_id}/totp/reset", status_code=status.HTTP_204_NO_CONTENT)
async def reset_totp(user_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    """For a lost authenticator: removes TOTP so the account can enrol again."""
    async with Auditor(ctx, principal).action(
        db, "totp.reset", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        user.totp_enabled = False
        user.totp_secret_enc = None
        user.totp_pending_secret_enc = None
        user.totp_last_step = None
        await revoke_user_sessions(db, user.id, "totp_reset")


@router.post("/{user_id}/unlock", response_model=UserOut)
async def unlock_user(user_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> User:
    """Lift a lockout early: clears the failure counter and the lock time."""
    async with Auditor(ctx, principal).action(
        db, "user.unlock", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        rec.details = {
            "locked_until": None if user.locked_until is None else user.locked_until.isoformat(),
            "failed_login_count": user.failed_login_count,
        }
        user.locked_until = None
        user.failed_login_count = 0
        await db.flush()
        await db.refresh(user)
    return user


# --- roles -----------------------------------------------------------------------------


async def _new_assignment(
    db: AsyncSession, principal: Principal, user: User, body: RoleAssignmentCreate
) -> RoleAssignment:
    """A validated, not yet added assignment of ``body`` to ``user`` (in the user's tenant)."""
    site_tenant: uuid.UUID | None = None
    if body.site_id is not None:
        site = await db.get(Site, body.site_id)
        # Same answer for "missing" and "other tenant's site": existence is not revealed.
        if site is None or site.tenant_id != user.tenant_id:
            raise unprocessable("site_not_in_user_tenant")
        site_tenant = site.tenant_id
    try:
        validate_assignment_scope(body.role, user.tenant_id, body.site_id, site_tenant)
    except AssignmentScopeError as exc:
        raise unprocessable(str(exc)) from None
    # System administrators always keep local login (password + TOTP); also a DB trigger.
    if body.role is Role.SYSTEM_ADMIN and not is_local(user):
        raise unprocessable("system_admin_requires_local")
    if body.role is Role.SYSTEM_ADMIN:
        policy = await load_settings(db)
        if policy.require_admin_trusted_ip and not await load_networks(db, user.id):
            raise conflict("trusted_ip_required_for_system_admin")
    existing = await db.scalar(
        select(RoleAssignment.id).where(
            RoleAssignment.user_id == user.id,
            RoleAssignment.role == body.role,
            RoleAssignment.site_id.is_(None)
            if body.site_id is None
            else RoleAssignment.site_id == body.site_id,
        )
    )
    if existing:
        raise conflict("role_already_assigned")
    return RoleAssignment(
        user_id=user.id,
        role=body.role,
        tenant_id=user.tenant_id,
        site_id=body.site_id,
        created_by=principal.user_id,
    )


@router.get("/{user_id}/roles", response_model=list[RoleAssignmentOut])
async def list_roles(
    user_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[RoleAssignment]:
    user = await load_user(db, principal, user_id)
    rows = await db.scalars(
        select(RoleAssignment)
        .where(RoleAssignment.user_id == user.id)
        .order_by(RoleAssignment.created_at)
    )
    return list(rows)


@router.post(
    "/{user_id}/roles", response_model=RoleAssignmentOut, status_code=status.HTTP_201_CREATED
)
async def assign_role(
    user_id: uuid.UUID, body: RoleAssignmentCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> RoleAssignment:
    async with Auditor(ctx, principal).action(
        db, "role.assign", object_type="user", object_id=user_id
    ) as rec:
        rec.details = body.model_dump(mode="json")
        user = await load_managed_user(db, principal, user_id, rec)
        rec.site_id = body.site_id
        assignment = await _new_assignment(db, principal, user, body)
        db.add(assignment)
        await db.flush()
        await db.refresh(assignment)
        await revoke_user_sessions(db, user.id, "roles_changed")
    return assignment


@router.delete("/{user_id}/roles/{assignment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_role(
    user_id: uuid.UUID, assignment_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> None:
    async with Auditor(ctx, principal).action(
        db, "role.remove", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        assignment = await db.scalar(
            select(RoleAssignment).where(
                RoleAssignment.id == assignment_id, RoleAssignment.user_id == user.id
            )
        )
        if assignment is None:
            raise not_found()
        rec.site_id = assignment.site_id
        rec.details = {"role": assignment.role, "site_id": assignment.site_id}
        if assignment.role is Role.SYSTEM_ADMIN:
            await _guard_last_admin(db, user)
        await db.delete(assignment)
        await revoke_user_sessions(db, user.id, "roles_changed")


# --- external identities ---------------------------------------------------------------


@router.get("/{user_id}/identities", response_model=list[UserIdentityOut])
async def list_identities(
    user_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[UserIdentityOut]:
    user = await load_user(db, principal, user_id)
    rows = await db.execute(
        select(UserIdentity, TenantIdp.name, TenantIdp.type)
        .join(TenantIdp, TenantIdp.id == UserIdentity.provider_id)
        .where(UserIdentity.user_id == user.id)
        .order_by(UserIdentity.created_at)
    )
    return [
        UserIdentityOut(
            id=ident.id,
            idp_id=ident.provider_id,
            idp_name=name,
            idp_type=kind,
            subject=ident.subject,
            email=ident.email,
            last_login_at=ident.last_login_at,
            created_at=ident.created_at,
        )
        for ident, name, kind in rows
    ]


@router.delete("/{user_id}/identities/{identity_id}", status_code=status.HTTP_204_NO_CONTENT)
async def unbind_identity(
    user_id: uuid.UUID, identity_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> None:
    """Remove a binding; the next login from that source binds again by email (or fails)."""
    async with Auditor(ctx, principal).action(
        db, "user_identity.delete", object_type="user", object_id=user_id
    ) as rec:
        user = await load_managed_user(db, principal, user_id, rec)
        ident = await db.scalar(
            select(UserIdentity).where(
                UserIdentity.id == identity_id, UserIdentity.user_id == user.id
            )
        )
        if ident is None:
            raise not_found()
        rec.details = {
            "idp_id": str(ident.provider_id),
            "subject": ident.subject,
            "email": ident.email,
        }
        await db.delete(ident)
        await revoke_user_sessions(db, user.id, "identity_unbound")


# --- trusted IPs -----------------------------------------------------------------------


@router.get("/{user_id}/trusted-ips", response_model=TrustedIPList)
async def user_trusted_ips(
    user_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> TrustedIPList:
    user = await load_user(db, principal, user_id)
    policy = await load_settings(db)
    rows = await load_entries(db, user.id)
    return TrustedIPList(
        entries=[TrustedIPOut.model_validate(r) for r in rows],
        max_entries=policy.trusted_ip_max_per_user,
        can_edit=can_edit_trusted_ips(principal, user),
        client_ip=None if ctx.client_ip is None else str(ctx.client_ip),
    )


@router.put("/{user_id}/trusted-ips", response_model=TrustedIPList)
async def replace_user_trusted_ips(
    user_id: uuid.UUID, body: TrustedIPReplace, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> TrustedIPList:
    async with Auditor(ctx, principal).action(
        db, "trusted_ip.replace", object_type="user", object_id=user_id
    ) as rec:
        user = await load_user(db, principal, user_id, rec)
        if not can_edit_trusted_ips(principal, user):
            raise forbidden()
        await replace_trusted_ips(
            db,
            ctx,
            principal,
            user,
            [(e.network, e.note) for e in body.entries],
            confirm_lockout=body.confirm_lockout,
            rec=rec,
        )
    return await user_trusted_ips(user_id, principal, db, ctx)
