"""Replacement policies ("本次更換政策", M3 WP-5): manage the rule sets the worker applies to
every inspection (``app.checker.policy``).

Levels (M3-Q07): platform policies (``tenant_id`` NULL) apply to every tenant and are managed
by system administrators; tenant policies apply to that tenant's inspections and are managed by
its tenant administrators (``policy.manage``, M3-Q22). Anyone with ``inspect.read`` reads the
platform policies and those of their tenants. Writes are audited with before / after values
(01 "設定變更"); reads are not (M1a).
"""

import uuid
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.policy_schemas import PolicyCert, PolicyCreate, PolicyOut, PolicyUpdate
from app.audit.auditor import Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.parse import fingerprint
from app.certs.policy import is_ca
from app.models import ReplacementPolicy, Tenant

router = APIRouter(prefix="/api/replacement-policies", tags=["replacement-policies"])

P = Permission
OBJECT_TYPE = "replacement_policy"
CERT_MAX_BYTES = 64 * 1024
INVALID = "policy_certificate_invalid"
NOT_CA = "policy_certificate_not_ca"
KEY_NOT_ALLOWED = "policy_private_key_not_allowed"
LISTS = ("new_intermediates", "old_intermediates", "expected_chain")


def _require(principal: Principal, perm: Permission) -> None:
    if perm not in principal.permissions():
        raise forbidden()


def _visible(principal: Principal) -> ColumnElement[bool]:
    """Platform policies, plus the tenants' policies the caller reads results of."""
    return or_(
        ReplacementPolicy.tenant_id.is_(None),
        principal.tenant_filter(P.INSPECT_READ, ReplacementPolicy.tenant_id),
    )


async def _load(db: AsyncSession, principal: Principal, policy_id: uuid.UUID) -> ReplacementPolicy:
    policy = await db.scalar(
        select(ReplacementPolicy).where(ReplacementPolicy.id == policy_id, _visible(principal))
    )
    if policy is None:
        raise not_found()
    return policy


def _certificates(field: str, items: list[bytes]) -> list[bytes]:
    """CA certificates (PEM or DER, one per item) as DER; 422 with the field and position."""
    ders: list[bytes] = []
    for index, data in enumerate(items):
        where = {"field": field, "index": index}
        if b"PRIVATE KEY" in data:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": KEY_NOT_ALLOWED, **where}
            )
        if len(data) > CERT_MAX_BYTES:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": INVALID, **where})
        try:
            if b"-----BEGIN" in data:
                certs = x509.load_pem_x509_certificates(data)
                if len(certs) != 1:
                    raise ValueError
                cert = certs[0]
            else:
                cert = x509.load_der_x509_certificate(data)
        except ValueError:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": INVALID, **where}
            ) from None
        if not is_ca(cert):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": NOT_CA, **where})
        ders.append(cert.public_bytes(serialization.Encoding.DER))
    return ders


def _fingerprints(ders: list[bytes] | None) -> list[str] | None:
    if ders is None:
        return None
    return [fingerprint(x509.load_der_x509_certificate(d)) for d in ders]


def _cert_out(der: bytes) -> PolicyCert:
    cert = x509.load_der_x509_certificate(der)
    return PolicyCert(
        sha256=fingerprint(cert),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


def _out(policy: ReplacementPolicy) -> PolicyOut:
    return PolicyOut(
        id=policy.id,
        tenant_id=policy.tenant_id,
        name=policy.name,
        description=policy.description,
        enabled=policy.enabled,
        new_intermediates=[_cert_out(d) for d in policy.new_intermediates],
        old_intermediates=[_cert_out(d) for d in policy.old_intermediates],
        expected_chain=(
            None if policy.expected_chain is None else [_cert_out(d) for d in policy.expected_chain]
        ),
        issued_after=policy.issued_after,
        created_by=policy.created_by,
        created_at=policy.created_at,
        updated_at=policy.updated_at,
    )


async def _name_taken(
    db: AsyncSession, tenant_id: uuid.UUID | None, name: str, exclude: uuid.UUID | None = None
) -> bool:
    query = select(ReplacementPolicy.id).where(
        ReplacementPolicy.tenant_id.is_not_distinct_from(tenant_id),
        ReplacementPolicy.name == name,
    )
    if exclude is not None:
        query = query.where(ReplacementPolicy.id != exclude)
    return await db.scalar(query) is not None


def _audit_value(key: str, value: Any) -> Any:
    if key in LISTS:
        return _fingerprints(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


@router.get("", response_model=list[PolicyOut])
async def list_policies(
    principal: CurrentPrincipal, db: DB, tenant_id: uuid.UUID | None = None
) -> list[PolicyOut]:
    """``tenant_id`` narrows to that tenant's policies plus the platform ones."""
    _require(principal, P.INSPECT_READ)
    query = select(ReplacementPolicy).where(_visible(principal))
    if tenant_id is not None:
        query = query.where(
            or_(ReplacementPolicy.tenant_id.is_(None), ReplacementPolicy.tenant_id == tenant_id)
        )
    rows = await db.scalars(
        query.order_by(
            ReplacementPolicy.tenant_id.is_not(None),
            ReplacementPolicy.tenant_id,
            ReplacementPolicy.name,
        )
    )
    return [_out(p) for p in rows]


@router.get("/{policy_id}", response_model=PolicyOut)
async def get_policy(policy_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> PolicyOut:
    _require(principal, P.INSPECT_READ)
    return _out(await _load(db, principal, policy_id))


@router.post("", response_model=PolicyOut, status_code=status.HTTP_201_CREATED)
async def create_policy(
    body: PolicyCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> PolicyOut:
    async with Auditor(ctx, principal).action(
        db, "replacement_policy.create", object_type=OBJECT_TYPE
    ) as rec:
        rec.details = {"name": body.name}
        _require(principal, P.POLICY_MANAGE)
        tenant_id = body.tenant_id
        if tenant_id is None and not principal.can_platform(P.POLICY_MANAGE):
            tenants = principal.tenant_ids_for(P.POLICY_MANAGE)
            if len(tenants) != 1:
                raise unprocessable("tenant_required")
            tenant_id = next(iter(tenants))
        if tenant_id is not None:
            if not principal.can_tenant(P.POLICY_MANAGE, tenant_id):
                raise not_found()
            if await db.get(Tenant, tenant_id) is None:
                raise not_found()
        rec.tenant_id = tenant_id
        new = _certificates("new_intermediates", body.new_intermediates)
        old = _certificates("old_intermediates", body.old_intermediates or [])
        chain = (
            _certificates("expected_chain", body.expected_chain) if body.expected_chain else None
        )
        if await _name_taken(db, tenant_id, body.name):
            raise conflict("policy_name_taken")
        policy = ReplacementPolicy(
            tenant_id=tenant_id,
            name=body.name,
            description=body.description or None,
            enabled=True if body.enabled is None else body.enabled,
            new_intermediates=new,
            old_intermediates=old,
            expected_chain=chain,
            issued_after=body.issued_after,
            created_by=principal.user_id,
        )
        db.add(policy)
        await db.flush()
        await db.refresh(policy)
        rec.object_id = policy.id
        rec.details.update(
            {
                "enabled": policy.enabled,
                "issued_after": _audit_value("issued_after", policy.issued_after),
                **{k: _audit_value(k, getattr(policy, k)) for k in LISTS},
            }
        )
    return _out(policy)


@router.patch("/{policy_id}", response_model=PolicyOut)
async def update_policy(
    policy_id: uuid.UUID, body: PolicyUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> PolicyOut:
    async with Auditor(ctx, principal).action(
        db, "replacement_policy.update", object_type=OBJECT_TYPE, object_id=policy_id
    ) as rec:
        _require(principal, P.POLICY_MANAGE)
        policy = await _load(db, principal, policy_id)
        rec.tenant_id = policy.tenant_id
        rec.details = {"name": policy.name}
        if not principal.can_tenant(P.POLICY_MANAGE, policy.tenant_id):
            raise forbidden()
        updates: dict[str, Any] = {}
        if body.name is not None:
            if await _name_taken(db, policy.tenant_id, body.name, exclude=policy.id):
                raise conflict("policy_name_taken")
            updates["name"] = body.name
        if body.description is not None:
            updates["description"] = body.description or None
        if body.enabled is not None:
            updates["enabled"] = body.enabled
        if body.new_intermediates is not None:
            updates["new_intermediates"] = _certificates(
                "new_intermediates", body.new_intermediates
            )
        if body.old_intermediates is not None:
            updates["old_intermediates"] = _certificates(
                "old_intermediates", body.old_intermediates
            )
        if body.expected_chain is not None:
            updates["expected_chain"] = (
                _certificates("expected_chain", body.expected_chain)
                if body.expected_chain
                else None
            )
        if body.clear_issued_after:
            updates["issued_after"] = None
        elif body.issued_after is not None:
            updates["issued_after"] = body.issued_after
        changes: dict[str, dict[str, Any]] = {}
        for key, value in updates.items():
            old = getattr(policy, key)
            if old != value:
                changes[key] = {"old": _audit_value(key, old), "new": _audit_value(key, value)}
                setattr(policy, key, value)
        rec.details["changes"] = changes
        await db.flush()
        await db.refresh(policy)
    return _out(policy)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(
    policy_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Response:
    """Stored reports keep the policy's name and result as they were."""
    async with Auditor(ctx, principal).action(
        db, "replacement_policy.delete", object_type=OBJECT_TYPE, object_id=policy_id
    ) as rec:
        _require(principal, P.POLICY_MANAGE)
        policy = await _load(db, principal, policy_id)
        rec.tenant_id = policy.tenant_id
        rec.details = {"name": policy.name}
        if not principal.can_tenant(P.POLICY_MANAGE, policy.tenant_id):
            raise forbidden()
        await db.delete(policy)
        await db.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
