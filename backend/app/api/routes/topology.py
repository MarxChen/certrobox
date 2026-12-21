"""Certificate topology (UI v2 WP-4, approved 2026-12-13): read-only views for the topology
canvas, from a certificate (certificate → bindings → targets), from a push target (target →
bindings → certificates), or of everything the caller can read (overview, capped).

Scope is that of the existing binding lists: ``cert.read``, certificates through
``read_filter``, targets through their Site (``site_filter``); out of scope is 404. Each binding
carries its most recent push job, found with one query on ``(binding_id, created_at)`` instead
of paging through the push history in the browser. Reads are not audited (M1a).
"""

import uuid
from collections.abc import Collection, Sequence

from fastapi import APIRouter
from pydantic import ValidationError
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import InventoryRecord
from app.api.cert_schemas import CertificateOut
from app.api.deps import DB, CurrentPrincipal
from app.api.routes.certificates import _certificate_out, _current, _load
from app.api.routes.targets import (
    Devices,
    _binding_counts,
    _binding_outs,
    _load_target,
    _readable,
    _require,
    _target_out,
)
from app.api.target_schemas import BindingOut
from app.api.topology_schemas import (
    CertificateTopology,
    OverviewTopology,
    TargetTopology,
    TopologyBinding,
    TopologyJob,
    TopologySite,
    TopologyUsage,
)
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.scope import read_filter
from app.models import Binding, Certificate, Site, Target, TargetInventory
from app.models.push import PushJob, PushJobType
from app.services import certificates as svc

router = APIRouter(prefix="/api/topology", tags=["topology"])

# The overview draws at most this many bindings (owner decision 2026-12-13): about what still
# reads on one canvas; beyond it the page asks to pick a certificate or a device.
OVERVIEW_LIMIT = 200


async def _last_jobs(
    db: AsyncSession, binding_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, PushJob]:
    """The newest push job of each binding. Cleanup jobs only tidy old objects and remove jobs
    belong to deleted bindings, so neither says whether the certificate is on the device."""
    if not binding_ids:
        return {}
    jobs = await db.scalars(
        select(PushJob)
        .where(PushJob.binding_id.in_(binding_ids), PushJob.job_type == PushJobType.PUSH)
        .order_by(PushJob.binding_id, PushJob.created_at.desc(), PushJob.id.desc())
        .ext(distinct_on(PushJob.binding_id))
    )
    return {job.binding_id: job for job in jobs}


async def _usages(
    db: AsyncSession, rows: Sequence[tuple[Binding, Target, str]]
) -> dict[uuid.UUID, TopologyUsage]:
    """Each binding's scope usage from its target's last device read (M5 WP-2e). Only targets
    already in ``rows`` (read through ``_readable``) are looked up, and a read counts only for
    the target's own organization (the database also enforces this with a composite foreign
    key; the check here is defence in depth). A stored read that no longer validates is
    skipped."""
    targets = {target.id: target for _, target, _ in rows}
    if not targets:
        return {}
    reads = {
        row.target_id: row
        for row in await db.scalars(
            select(TargetInventory).where(TargetInventory.target_id.in_(targets))
        )
        if row.tenant_id == targets[row.target_id].tenant_id
    }
    parsed: dict[uuid.UUID, InventoryRecord | None] = {}
    for target_id, row in reads.items():
        try:
            parsed[target_id] = InventoryRecord.model_validate(row.data)
        except ValidationError:
            parsed[target_id] = None
    usages: dict[uuid.UUID, TopologyUsage] = {}
    for binding, target, _ in rows:
        record = parsed.get(target.id)
        if record is None or not binding.scope:
            continue
        for option in record.scopes.get(binding.service, []):
            if option.scope == binding.scope:
                usages[binding.id] = TopologyUsage(
                    used_by=list(option.used_by), read_at=reads[target.id].read_at
                )
                break
    return usages


def _with_jobs(
    outs: Sequence[BindingOut],
    jobs: dict[uuid.UUID, PushJob],
    usages: dict[uuid.UUID, TopologyUsage],
) -> list[TopologyBinding]:
    result = []
    for out in outs:
        job = jobs.get(out.id)
        last = (
            None
            if job is None
            else TopologyJob(
                id=job.id,
                status=job.status,
                outcome=job.outcome,
                code=job.code,
                created_at=job.created_at,
                finished_at=job.finished_at,
            )
        )
        result.append(TopologyBinding(**out.model_dump(), last_job=last, usage=usages.get(out.id)))
    return result


async def _sites(db: AsyncSession, site_ids: Collection[uuid.UUID]) -> list[TopologySite]:
    if not site_ids:
        return []
    rows = await db.execute(
        select(Site.id, Site.name).where(Site.id.in_(site_ids)).order_by(Site.name)
    )
    return [TopologySite(id=site_id, name=name) for site_id, name in rows]


async def _rows(
    db: AsyncSession, principal: Principal, condition: ColumnElement[bool]
) -> list[tuple[Binding, Target, str]]:
    result = await db.execute(
        select(Binding, Target, Certificate.name)
        .join(Target, Target.id == Binding.target_id)
        .join(Certificate, Certificate.id == Binding.certificate_id)
        .where(_readable(principal), condition)
        .order_by(Target.name, Binding.service)
    )
    return [(binding, target, name) for binding, target, name in result]


async def _readable_certificates(
    db: AsyncSession, principal: Principal, certificate_ids: Collection[uuid.UUID]
) -> list[CertificateOut]:
    """The bound certificates the caller may read; others are shown by name only."""
    if not certificate_ids:
        return []
    certs = list(
        await db.scalars(
            select(Certificate)
            .where(Certificate.id.in_(certificate_ids), read_filter(principal))
            .order_by(Certificate.name)
        )
    )
    sites = await svc.site_ids_by_certificate(db, [c.id for c in certs])
    return [await _certificate_out(db, c, sites[c.id], await _current(db, c)) for c in certs]


@router.get("/certificates/{certificate_id}", response_model=CertificateTopology)
async def certificate_topology(
    certificate_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> CertificateTopology:
    _require(principal, Permission.CERT_READ)
    cert = await _load(db, principal, certificate_id)
    cert_out = await _certificate_out(
        db, cert, await svc.site_ids_of(db, cert.id), await _current(db, cert)
    )
    rows = await _rows(db, principal, Binding.certificate_id == cert.id)
    targets: dict[uuid.UUID, Target] = {}
    for _, target, _ in rows:
        targets.setdefault(target.id, target)
    counts = await _binding_counts(db, list(targets))
    outs = await _binding_outs(db, devices, rows)
    return CertificateTopology(
        certificate=cert_out,
        bindings=_with_jobs(
            outs, await _last_jobs(db, [o.id for o in outs]), await _usages(db, rows)
        ),
        targets=[_target_out(t, counts.get(t.id, 0)) for t in targets.values()],
        sites=await _sites(db, {t.site_id for t in targets.values()}),
    )


@router.get("/targets/{target_id}", response_model=TargetTopology)
async def target_topology(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> TargetTopology:
    _require(principal, Permission.CERT_READ)
    target = await _load_target(db, principal, target_id)
    rows = await _rows(db, principal, Binding.target_id == target.id)
    outs = await _binding_outs(db, devices, rows)
    return TargetTopology(
        target=_target_out(target, len(outs)),
        bindings=_with_jobs(
            outs, await _last_jobs(db, [o.id for o in outs]), await _usages(db, rows)
        ),
        certificates=await _readable_certificates(db, principal, {o.certificate_id for o in outs}),
        sites=await _sites(db, {target.site_id}),
    )


@router.get("/overview", response_model=OverviewTopology)
async def overview_topology(
    principal: CurrentPrincipal, db: DB, devices: Devices
) -> OverviewTopology:
    """Every binding the caller can read, the first OVERVIEW_LIMIT by certificate name, target
    name and service. Scope is that of the binding lists (targets through their Site)."""
    _require(principal, Permission.CERT_READ)
    total = await db.scalar(
        select(func.count())
        .select_from(Binding)
        .join(Target, Target.id == Binding.target_id)
        .where(_readable(principal))
    )
    result = await db.execute(
        select(Binding, Target, Certificate.name)
        .join(Target, Target.id == Binding.target_id)
        .join(Certificate, Certificate.id == Binding.certificate_id)
        .where(_readable(principal))
        .order_by(Certificate.name, Certificate.id, Target.name, Binding.service, Binding.id)
        .limit(OVERVIEW_LIMIT)
    )
    rows = [(binding, target, name) for binding, target, name in result]
    targets: dict[uuid.UUID, Target] = {}
    for _, target, _ in rows:
        targets.setdefault(target.id, target)
    counts = await _binding_counts(db, list(targets))
    outs = await _binding_outs(db, devices, rows)
    return OverviewTopology(
        bindings=_with_jobs(
            outs, await _last_jobs(db, [o.id for o in outs]), await _usages(db, rows)
        ),
        certificates=await _readable_certificates(db, principal, {o.certificate_id for o in outs}),
        targets=[_target_out(t, counts.get(t.id, 0)) for t in targets.values()],
        sites=await _sites(db, {t.site_id for t in targets.values()}),
        total=total or 0,
        limit=OVERVIEW_LIMIT,
    )
