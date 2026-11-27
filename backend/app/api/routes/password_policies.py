"""Password policy management.

System-level policies (tenant NULL) are visible to everyone holding ``password_policy.manage``
but only platform scope may change them. Tenant policies follow the usual tenant scope (404
outside it). A caller without platform scope may not create, change or assign a policy that is
looser than the system default in any rule (422 ``policy_below_system_default``).
"""

import uuid
from typing import Any

from fastapi import APIRouter, status
from sqlalchemy import ColumnElement, and_, false, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    DB,
    Ctx,
    CurrentPrincipal,
    conflict,
    forbidden,
    not_found,
    policy_below_floor,
    unprocessable,
)
from app.api.policy_views import policy_view, policy_views
from app.api.routes.tenants import load_tenant
from app.api.schemas import (
    PasswordPolicyCopy,
    PasswordPolicyCreate,
    PasswordPolicyOut,
    PasswordPolicyUpdate,
)
from app.audit.auditor import Auditor
from app.auth.password_policy import RULE_FIELDS, PolicyRules, looser_fields
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.models import PasswordPolicy, User
from app.models.password_policy import NAME_MAX
from app.services.passwords import system_default

router = APIRouter(prefix="/api/password-policies", tags=["password-policies"])
PERM = Permission.PASSWORD_POLICY_MANAGE


def _visible(principal: Principal) -> ColumnElement[bool]:
    """System policies plus the tenants in scope; nothing without the permission."""
    if not (principal.is_platform_for(PERM) or principal.tenant_ids_for(PERM)):
        return false()
    return or_(
        PasswordPolicy.tenant_id.is_(None), principal.tenant_filter(PERM, PasswordPolicy.tenant_id)
    )


def _require_any(principal: Principal) -> None:
    if not (principal.is_platform_for(PERM) or principal.tenant_ids_for(PERM)):
        raise forbidden()


async def load_policy(
    db: AsyncSession, principal: Principal, policy_id: uuid.UUID
) -> PasswordPolicy:
    _require_any(principal)
    policy = await db.scalar(
        select(PasswordPolicy).where(PasswordPolicy.id == policy_id, _visible(principal))
    )
    if policy is None:
        raise not_found()
    return policy


def _rules_problems(rules: PolicyRules) -> str | None:
    classes = rules.min_upper + rules.min_lower + rules.min_digit + rules.min_symbol
    if classes > rules.min_length:
        return "class_minimums_exceed_length"
    if rules.max_age_days and rules.expiry_reminder_days >= rules.max_age_days:
        return "reminder_not_before_expiry"
    return None


async def _check_rules(
    db: AsyncSession, principal: Principal, rules: PolicyRules, tenant_id: uuid.UUID | None
) -> None:
    problem = _rules_problems(rules)
    if problem:
        raise unprocessable(problem)
    if tenant_id is not None and not principal.is_platform_for(PERM):
        looser = looser_fields(rules, PolicyRules.from_model(await system_default(db)))
        if looser:
            raise policy_below_floor(looser)


async def _name_taken(
    db: AsyncSession, tenant_id: uuid.UUID | None, name: str, exclude: uuid.UUID | None = None
) -> bool:
    query = select(PasswordPolicy.id).where(
        PasswordPolicy.tenant_id.is_not_distinct_from(tenant_id), PasswordPolicy.name == name
    )
    if exclude is not None:
        query = query.where(PasswordPolicy.id != exclude)
    return await db.scalar(query) is not None


async def _clear_default(db: AsyncSession, tenant_id: uuid.UUID | None) -> uuid.UUID | None:
    """Unset the current default of this level; returns its id."""
    previous = await db.scalar(
        select(PasswordPolicy.id).where(
            PasswordPolicy.tenant_id.is_not_distinct_from(tenant_id),
            PasswordPolicy.is_default.is_(True),
        )
    )
    if previous is not None:
        await db.execute(
            update(PasswordPolicy).where(PasswordPolicy.id == previous).values(is_default=False)
        )
        await db.flush()
    return previous


def governed_accounts(policy: PasswordPolicy) -> ColumnElement[bool]:
    """Local accounts whose effective policy is ``policy``."""
    clauses: list[ColumnElement[bool]] = [User.password_policy_id == policy.id]
    if policy.is_default and policy.tenant_id is not None:
        clauses.append(and_(User.password_policy_id.is_(None), User.tenant_id == policy.tenant_id))
    elif policy.is_default:
        # System default: platform accounts, and tenant accounts whose tenant has no default.
        tenants_with_default = select(PasswordPolicy.tenant_id).where(
            PasswordPolicy.tenant_id.is_not(None), PasswordPolicy.is_default.is_(True)
        )
        clauses.append(
            and_(
                User.password_policy_id.is_(None),
                or_(User.tenant_id.is_(None), User.tenant_id.not_in(tenants_with_default)),
            )
        )
    return and_(or_(*clauses), User.password_hash.is_not(None))


async def _require_change(db: AsyncSession, policy: PasswordPolicy) -> int:
    result = await db.execute(
        update(User)
        .where(governed_accounts(policy))
        .values(must_change_password=True)
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0) or 0)


@router.get("", response_model=list[PasswordPolicyOut])
async def list_policies(
    principal: CurrentPrincipal, db: DB, tenant_id: uuid.UUID | None = None
) -> list[PasswordPolicyOut]:
    """``tenant_id`` narrows to that tenant's policies plus the system-level ones."""
    _require_any(principal)
    query = select(PasswordPolicy).where(_visible(principal))
    if tenant_id is not None:
        query = query.where(
            or_(PasswordPolicy.tenant_id.is_(None), PasswordPolicy.tenant_id == tenant_id)
        )
    rows = await db.scalars(
        query.order_by(
            PasswordPolicy.tenant_id.is_not(None), PasswordPolicy.tenant_id, PasswordPolicy.name
        )
    )
    return await policy_views(db, list(rows))


@router.get("/{policy_id}", response_model=PasswordPolicyOut)
async def get_policy(policy_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> Any:
    return await policy_view(db, await load_policy(db, principal, policy_id))


@router.post("", response_model=PasswordPolicyOut, status_code=status.HTTP_201_CREATED)
async def create_policy(
    body: PasswordPolicyCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> PasswordPolicyOut:
    async with Auditor(ctx, principal).action(
        db, "password_policy.create", object_type="password_policy"
    ) as rec:
        rec.tenant_id = body.tenant_id
        rec.details = body.model_dump(mode="json")
        if body.tenant_id is None:
            if not principal.can_platform(PERM):
                raise forbidden()
        else:
            await load_tenant(db, principal, body.tenant_id)
            if not principal.can_tenant(PERM, body.tenant_id):
                raise forbidden()
        rules = PolicyRules(**{f: getattr(body, f) for f in RULE_FIELDS})
        await _check_rules(db, principal, rules, body.tenant_id)
        if await _name_taken(db, body.tenant_id, body.name):
            raise conflict("policy_name_taken")
        if body.is_default:
            previous = await _clear_default(db, body.tenant_id)
            rec.details["previous_default"] = None if previous is None else str(previous)
        policy = PasswordPolicy(**{**body.model_dump(), "description": body.description or None})
        db.add(policy)
        await db.flush()
        await db.refresh(policy)
        rec.object_id = policy.id
    return await policy_view(db, policy)


@router.patch("/{policy_id}", response_model=PasswordPolicyOut)
async def update_policy(
    policy_id: uuid.UUID,
    body: PasswordPolicyUpdate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> PasswordPolicyOut:
    async with Auditor(ctx, principal).action(
        db, "password_policy.update", object_type="password_policy", object_id=policy_id
    ) as rec:
        policy = await load_policy(db, principal, policy_id)
        rec.tenant_id = policy.tenant_id
        if not principal.can_tenant(PERM, policy.tenant_id):
            raise forbidden()
        # null is treated like an absent field: unchanged ("" clears the description).
        updates = {
            k: v
            for k, v in body.model_dump(exclude={"require_password_change"}).items()
            if v is not None
        }
        if updates.get("description") == "":
            updates["description"] = None
        # Keys containing "password" are masked by the audit log; hence "require_change".
        rec.details = {"require_change": body.require_password_change}
        merged = PolicyRules(**{f: updates.get(f, getattr(policy, f)) for f in RULE_FIELDS})
        await _check_rules(db, principal, merged, policy.tenant_id)
        new_name = updates.get("name")
        if new_name and await _name_taken(db, policy.tenant_id, new_name, exclude=policy.id):
            raise conflict("policy_name_taken")
        make_default = updates.pop("is_default", None)
        if make_default is False and policy.is_default and policy.tenant_id is None:
            raise conflict("system_default_required")
        changes: dict[str, dict[str, Any]] = {}
        if make_default is not None and make_default != policy.is_default:
            if make_default:
                previous = await _clear_default(db, policy.tenant_id)
                rec.details["previous_default"] = None if previous is None else str(previous)
            changes["is_default"] = {"old": policy.is_default, "new": make_default}
            policy.is_default = make_default
        for key, value in updates.items():
            old = getattr(policy, key)
            if old != value:
                changes[key] = {"old": old, "new": value}
                setattr(policy, key, value)
        rec.details["changes"] = changes
        await db.flush()
        if body.require_password_change:
            rec.details["accounts_marked"] = await _require_change(db, policy)
        await db.refresh(policy)
    return await policy_view(db, policy)


COPY_SUFFIX = "複本"


async def _copy_name(db: AsyncSession, tenant_id: uuid.UUID | None, source: str) -> str:
    """``<source> (複本)``, then ``(複本 2)``, ``(複本 3)``... whichever is free at that level."""
    n = 1
    while True:
        suffix = f" ({COPY_SUFFIX})" if n == 1 else f" ({COPY_SUFFIX} {n})"
        name = source[: NAME_MAX - len(suffix)] + suffix
        if not await _name_taken(db, tenant_id, name):
            return name
        n += 1


def _copy_target(
    principal: Principal, source: PasswordPolicy, requested: uuid.UUID | None
) -> uuid.UUID | None:
    """Where a copy of ``source`` goes (see ``PasswordPolicyCopy``)."""
    if requested is not None:
        return requested
    if principal.can_tenant(PERM, source.tenant_id):
        return source.tenant_id
    own = principal.tenant_ids_for(PERM)
    if len(own) != 1:
        raise unprocessable("tenant_required")
    return next(iter(own))


@router.post(
    "/{policy_id}/copy", response_model=PasswordPolicyOut, status_code=status.HTTP_201_CREATED
)
async def copy_policy(
    policy_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    body: PasswordPolicyCopy | None = None,
) -> PasswordPolicyOut:
    """A new, non-default policy with the source's rules, named ``<source> (複本)``.

    Audited as ``password_policy.create`` with ``copied_from``. A copy into a tenant is held
    to the system-default floor like any other tenant policy the caller creates.
    """
    async with Auditor(ctx, principal).action(
        db, "password_policy.create", object_type="password_policy"
    ) as rec:
        rec.details = {"copied_from": str(policy_id)}
        source = await load_policy(db, principal, policy_id)
        tenant_id = _copy_target(principal, source, body.tenant_id if body else None)
        rec.tenant_id = tenant_id
        if tenant_id is None:
            if not principal.can_platform(PERM):
                raise forbidden()
        else:
            await load_tenant(db, principal, tenant_id)
            if not principal.can_tenant(PERM, tenant_id):
                raise forbidden()
        rules = PolicyRules.from_model(source)
        await _check_rules(db, principal, rules, tenant_id)
        policy = PasswordPolicy(
            tenant_id=tenant_id,
            name=await _copy_name(db, tenant_id, source.name),
            description=source.description,
            is_default=False,
            **{f: getattr(rules, f) for f in RULE_FIELDS},
        )
        db.add(policy)
        await db.flush()
        await db.refresh(policy)
        rec.object_id = policy.id
        rec.details["name"] = policy.name
        rec.details["tenant_id"] = None if tenant_id is None else str(tenant_id)
    return await policy_view(db, policy)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(
    policy_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> None:
    async with Auditor(ctx, principal).action(
        db, "password_policy.delete", object_type="password_policy", object_id=policy_id
    ) as rec:
        policy = await load_policy(db, principal, policy_id)
        rec.tenant_id = policy.tenant_id
        if not principal.can_tenant(PERM, policy.tenant_id):
            raise forbidden()
        rec.details = {"name": policy.name}
        if policy.is_default and policy.tenant_id is None:
            raise conflict("policy_is_system_default")
        if await db.scalar(select(User.id).where(User.password_policy_id == policy.id).limit(1)):
            raise conflict("policy_in_use")
        await db.delete(policy)


async def assignable_policy(
    db: AsyncSession,
    principal: Principal,
    tenant_id: uuid.UUID | None,
    policy_id: uuid.UUID | None,
) -> PasswordPolicy | None:
    """Validate a policy for an account in ``tenant_id`` (``None`` = inherit).

    Another tenant's policy is reported exactly like a missing one. Callers without platform
    scope may not assign a policy looser than the system default.
    """
    if policy_id is None:
        return None
    policy = await db.get(PasswordPolicy, policy_id)
    if policy is None or (policy.tenant_id is not None and policy.tenant_id != tenant_id):
        raise unprocessable("policy_not_available")
    if not principal.is_platform_for(Permission.USER_MANAGE):
        floor = await system_default(db)
        looser = looser_fields(PolicyRules.from_model(policy), PolicyRules.from_model(floor))
        if looser:
            raise policy_below_floor(looser)
    return policy
