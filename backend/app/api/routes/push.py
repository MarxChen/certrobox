"""Push jobs (M4 WP-2b, approved with AUTH-WP-2 on 2026-12-08).

- ``POST /api/bindings/{id}/push``: "push now" (``push.execute`` for the target's Site). The
  version defaults to the certificate's current version. Creates a queued ``push_job``, audits
  ``push.request`` and queues only the job's id (M4-Q02); answers 202 with the job. A target
  that is locked or already has a queued or running job is 409; a job that cannot start for
  another reason is 422. No fault injection here (W2-g).
- ``POST /api/bindings/{id}/remove``: delete the binding and take its certificate off the
  device (WP-7): a ``remove`` job, needing ``target.manage`` and ``push.execute``; the binding
  is deleted when the job succeeds. Same 202 / 409 / 422 answers.
- ``GET /api/push-jobs`` and ``GET /api/push-jobs/{id}`` (with its steps and the agent's
  result): ``cert.read`` for the job's Site. Reads are not audited (M1a).
- ``POST /api/targets/{id}/unlock``: a target locked after ``rollback_failed`` (G-16) is
  unlocked by someone with ``target.manage`` for its Site, with a reason; audited.

Jobs outside the caller's read scope are 404; readable but not allowed is 403.
"""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import Outcome
from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.push_schemas import (
    PushIn,
    PushJobDetail,
    PushJobOut,
    PushJobPage,
    PushStepOut,
    UnlockIn,
)
from app.api.routes.targets import Devices, target_out, usage_out
from app.api.target_schemas import TargetOut
from app.audit.auditor import Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.egress.errors import EgressError
from app.models import Binding, Certificate, CertVersion, PushJob, PushJobStep, Target
from app.models.push import PushJobType, PushStatus, PushTrigger
from app.push import service as svc
from app.push.last_read import Place, usages
from app.push.run import finish_job

router = APIRouter(tags=["push"])

P = Permission
VERSION_MISSING = "push_version_missing"
VERSION_NOT_FOUND = "push_version_not_found"
NOT_LOCKED = "target_not_locked"
# M5 WP-4t (T-6): no force push to a management interface.
FORCE_UNSUPPORTED = "push_force_unsupported"


def _readable(principal: Principal) -> ColumnElement[bool]:
    return principal.site_filter(P.CERT_READ, PushJob.tenant_id, PushJob.site_id)


async def _outs(db: AsyncSession, jobs: Sequence[PushJob]) -> list[PushJobOut]:
    """The jobs with their certificate's name and version number, for the push history
    (M4 WP-4b). Both rows share the job's tenant (composite foreign keys), so they are in the
    caller's read scope whenever the job is."""
    cert_ids = {job.certificate_id for job in jobs}
    version_ids = {job.version_id for job in jobs}
    names: dict[uuid.UUID, str] = {}
    numbers: dict[uuid.UUID, int] = {}
    if cert_ids:
        rows = await db.execute(
            select(Certificate.id, Certificate.name).where(Certificate.id.in_(cert_ids))
        )
        names = {cert_id: name for cert_id, name in rows}
        version_rows = await db.execute(
            select(CertVersion.id, CertVersion.version_no).where(CertVersion.id.in_(version_ids))
        )
        numbers = {version_id: number for version_id, number in version_rows}
    # The bindings that add an entry (WP-4k); a job's binding shares its tenant and target.
    adding: dict[uuid.UUID, str | None] = {}
    if jobs:
        binding_rows = await db.execute(
            select(Binding.id, Binding.adds_entry).where(
                Binding.id.in_({job.binding_id for job in jobs}), Binding.adds_entry.is_not(None)
            )
        )
        adding = {binding_id: entry for binding_id, entry in binding_rows}
    # The target belongs to the job's Site, so it is in the caller's read scope as well.
    used = await usages(
        db,
        {
            j.id: Place(j.target_id, j.tenant_id, j.service, j.scope, adding.get(j.binding_id))
            for j in jobs
        },
    )
    return [
        PushJobOut.model_validate(job, from_attributes=True).model_copy(
            update={
                "certificate_name": names.get(job.certificate_id),
                "version_no": numbers.get(job.version_id),
                "usage": usage_out(used.get(job.id)),
                "adds_entry": job.binding_id in adding,
            }
        )
        for job in jobs
    ]


async def _out(db: AsyncSession, job: PushJob) -> PushJobOut:
    return (await _outs(db, [job]))[0]


def _require_read(principal: Principal) -> None:
    if P.CERT_READ not in principal.permissions():
        raise forbidden()


async def _load_job(db: AsyncSession, principal: Principal, job_id: uuid.UUID) -> PushJob:
    _require_read(principal)
    job = await db.scalar(select(PushJob).where(PushJob.id == job_id, _readable(principal)))
    if job is None:
        raise not_found()
    return job


async def _version(db: AsyncSession, binding: Binding, version_id: uuid.UUID | None) -> CertVersion:
    if version_id is None:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(
                Certificate.id == binding.certificate_id,
                Certificate.tenant_id == binding.tenant_id,
            )
        )
        if version_id is None:
            raise unprocessable(VERSION_MISSING)
    version = await db.scalar(
        select(CertVersion).where(
            CertVersion.id == version_id,
            CertVersion.certificate_id == binding.certificate_id,
            CertVersion.tenant_id == binding.tenant_id,
        )
    )
    if version is None:
        raise unprocessable(VERSION_NOT_FOUND)
    return version


@router.post(
    "/api/bindings/{binding_id}/push",
    response_model=PushJobOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def push_now(
    binding_id: uuid.UUID,
    body: PushIn,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> PushJobOut:
    async with Auditor(ctx, principal).action(
        db, "push.request", object_type="binding", object_id=binding_id
    ) as rec:
        if P.PUSH_EXECUTE not in principal.permissions():
            raise forbidden()
        row = (
            await db.execute(
                select(Binding, Target)
                .join(Target, Target.id == Binding.target_id)
                .where(
                    Binding.id == binding_id,
                    principal.site_filter(P.CERT_READ, Target.tenant_id, Target.site_id),
                )
                .with_for_update()
            )
        ).first()
        if row is None:
            raise not_found()
        binding, target = row[0], row[1]
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {
            "target": target.name,
            "target_id": str(target.id),
            "service": binding.service,
            "scope": binding.scope,
            "certificate_id": str(binding.certificate_id),
        }
        if not principal.can_site(P.PUSH_EXECUTE, target.tenant_id, target.site_id):
            raise forbidden()
        version = await _version(db, binding, body.version_id)
        rec.details["version_id"] = str(version.id)
        if body.accept_no_rollback:
            rec.details["accept_no_rollback"] = True
        if body.force:
            rec.details["force"] = True
            definition = devices.get(target.kind)
            if definition is not None and definition.management_service == binding.service:
                # T-6: reading the setting back already needs the new certificate there.
                raise unprocessable(FORCE_UNSUPPORTED)
        try:
            await svc.check_startable(db, devices, target, binding, version, datetime.now(UTC))
            job = await svc.create_job(
                db,
                target=target,
                binding=binding,
                version_id=version.id,
                job_type=PushJobType.PUSH,
                trigger=PushTrigger.MANUAL,
                requested_by=principal.user.id,
                trace_id=ctx.trace_id,
                accept_no_rollback=body.accept_no_rollback,
                force=body.force,
            )
        except svc.PushRefused as refused:
            raise (conflict if refused.conflict else unprocessable)(refused.code) from None
        rec.details["job_id"] = str(job.id)
        job_id = job.id
    # Committed with the audit record: the worker always finds the row.
    return await _queue(ctx, devices, job_id)


async def _queue(ctx: Ctx, devices: Devices, job_id: uuid.UUID) -> PushJobOut:
    """Queue a committed job's id; when the queue is down, close the job as rejected (503)."""
    try:
        await ctx.egress.enqueue_push(job_id, ctx.trace_id)
    except EgressError as exc:
        async with ctx.sessionmaker() as s:
            queued = await s.get(PushJob, job_id, with_for_update=True)
            if queued is not None and queued.status is PushStatus.QUEUED:
                await finish_job(
                    s,
                    queued,
                    now=datetime.now(UTC),
                    outcome=Outcome.REJECTED,
                    code=exc.code,
                    result=None,
                    trace_id=ctx.trace_id,
                    devices=devices,
                )
                await s.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None
    async with ctx.sessionmaker() as s:
        stored = await s.get(PushJob, job_id)
        if stored is None:  # pragma: no cover - jobs are never deleted
            raise not_found()
        return await _out(s, stored)


async def _remove_version(db: AsyncSession, binding: Binding) -> uuid.UUID:
    """The version a remove job records (``push_job.version_id`` is required): the one on the
    device, else the certificate's current one, else its newest."""
    if binding.current_version_id is not None:
        return binding.current_version_id
    version_id = await db.scalar(
        select(Certificate.current_version_id).where(
            Certificate.id == binding.certificate_id,
            Certificate.tenant_id == binding.tenant_id,
        )
    )
    if version_id is None:
        version_id = await db.scalar(
            select(CertVersion.id)
            .where(
                CertVersion.certificate_id == binding.certificate_id,
                CertVersion.tenant_id == binding.tenant_id,
            )
            .order_by(CertVersion.created_at.desc())
            .limit(1)
        )
    if version_id is None:
        raise unprocessable(VERSION_MISSING)
    return version_id


@router.post(
    "/api/bindings/{binding_id}/remove",
    response_model=PushJobOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def remove_from_device(
    binding_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> PushJobOut:
    """Delete a binding and take its certificate off the device (WP-7, decided 2026-12-09).

    Needs both ``target.manage`` (deleting the binding) and ``push.execute`` (changing the
    device) for the target's Site (R-e). Queues a ``remove`` job; the binding is deleted when
    the job has taken the certificate off (R-b), and stays otherwise."""
    async with Auditor(ctx, principal).action(
        db, "push.request", object_type="binding", object_id=binding_id
    ) as rec:
        granted = principal.permissions()
        if P.PUSH_EXECUTE not in granted or P.TARGET_MANAGE not in granted:
            raise forbidden()
        row = (
            await db.execute(
                select(Binding, Target)
                .join(Target, Target.id == Binding.target_id)
                .where(
                    Binding.id == binding_id,
                    principal.site_filter(P.CERT_READ, Target.tenant_id, Target.site_id),
                )
                .with_for_update()
            )
        ).first()
        if row is None:
            raise not_found()
        binding, target = row[0], row[1]
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {
            "job_type": PushJobType.REMOVE.value,
            "remove_from_device": True,
            "target": target.name,
            "target_id": str(target.id),
            "service": binding.service,
            "scope": binding.scope,
            "certificate_id": str(binding.certificate_id),
        }
        if not (
            principal.can_site(P.PUSH_EXECUTE, target.tenant_id, target.site_id)
            and principal.can_site(P.TARGET_MANAGE, target.tenant_id, target.site_id)
        ):
            raise forbidden()
        version_id = await _remove_version(db, binding)
        try:
            await svc.check_startable(
                db,
                devices,
                target,
                binding,
                None,
                datetime.now(UTC),
                job_type=PushJobType.REMOVE,
            )
            job = await svc.create_job(
                db,
                target=target,
                binding=binding,
                version_id=version_id,
                job_type=PushJobType.REMOVE,
                trigger=PushTrigger.MANUAL,
                requested_by=principal.user.id,
                trace_id=ctx.trace_id,
            )
        except svc.PushRefused as refused:
            raise (conflict if refused.conflict else unprocessable)(refused.code) from None
        rec.details["job_id"] = str(job.id)
        job_id = job.id
    return await _queue(ctx, devices, job_id)


@router.get("/api/push-jobs", response_model=PushJobPage)
async def list_push_jobs(
    principal: CurrentPrincipal,
    db: DB,
    target_id: uuid.UUID | None = None,
    binding_id: uuid.UUID | None = None,
    certificate_id: uuid.UUID | None = None,
    outcome: Outcome | None = None,
    job_status: Annotated[PushStatus | None, Query(alias="status")] = None,
    job_type: PushJobType | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PushJobPage:
    _require_read(principal)
    conditions: list[ColumnElement[bool]] = [_readable(principal)]
    if target_id is not None:
        conditions.append(PushJob.target_id == target_id)
    if binding_id is not None:
        conditions.append(PushJob.binding_id == binding_id)
    if certificate_id is not None:
        conditions.append(PushJob.certificate_id == certificate_id)
    if outcome is not None:
        conditions.append(PushJob.outcome == outcome)
    if job_status is not None:
        conditions.append(PushJob.status == job_status)
    if job_type is not None:
        conditions.append(PushJob.job_type == job_type)
    total = await db.scalar(select(func.count()).select_from(PushJob).where(*conditions))
    jobs = list(
        await db.scalars(
            select(PushJob)
            .where(*conditions)
            .order_by(PushJob.created_at.desc(), PushJob.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return PushJobPage(items=await _outs(db, jobs), total=int(total or 0))


@router.get("/api/push-jobs/{job_id}", response_model=PushJobDetail)
async def get_push_job(job_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> PushJobDetail:
    job = await _load_job(db, principal, job_id)
    steps = await db.scalars(
        select(PushJobStep).where(PushJobStep.job_id == job.id).order_by(PushJobStep.seq)
    )
    return PushJobDetail(
        **(await _out(db, job)).model_dump(),
        steps=[PushStepOut.model_validate(s, from_attributes=True) for s in steps],
        result=job.result,
    )


@router.post("/api/targets/{target_id}/unlock", response_model=TargetOut)
async def unlock_target(
    target_id: uuid.UUID, body: UnlockIn, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> TargetOut:
    async with Auditor(ctx, principal).action(
        db, "target.unlock", object_type="target", object_id=target_id
    ) as rec:
        if P.TARGET_MANAGE not in principal.permissions():
            raise forbidden()
        target = await db.scalar(
            select(Target)
            .where(
                Target.id == target_id,
                principal.site_filter(P.CERT_READ, Target.tenant_id, Target.site_id),
            )
            .with_for_update()
        )
        if target is None:
            raise not_found()
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name, "reason": body.reason}
        if not principal.can_site(P.TARGET_MANAGE, target.tenant_id, target.site_id):
            raise forbidden()
        if target.locked_at is None:
            raise conflict(NOT_LOCKED)
        rec.details.update(
            {
                # Not "lock_code": audit keys containing "code" are masked (M1d).
                "lock_cause": target.lock_code,
                "lock_job_id": None if target.lock_job_id is None else str(target.lock_job_id),
                "locked_at": target.locked_at.isoformat(),
            }
        )
        target.locked_at = None
        target.lock_code = None
        target.lock_job_id = None
        await db.flush()
        await db.refresh(target)
        return await target_out(db, principal, target)
