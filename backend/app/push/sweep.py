"""Periodic push housekeeping, run by the worker when the scheduler asks (M4 WP-2b).

``sweep`` (every few minutes):

- a job running for longer than ``STALE_RUNNING`` lost its worker (restart, crash): it is
  closed as ``unconfirmed`` / ``worker_lost`` (a push may have changed the device, so a person
  has to look; no automatic retry). A cleanup is closed as ``failed_unchanged``: a cleanup
  never touches what a service uses.
- a job queued for longer than ``STALE_QUEUED`` was never started (the queue dropped it):
  closed as ``rejected`` / ``job_not_started``.
- a failed push whose one automatic retry is due (W2-d) gets a new job (``trigger=retry``,
  ``retry_of``, ``attempt=2``) when it may still start; otherwise the retry is dropped and
  audited.

``schedule_cleanups`` (once a day, M4-Q09): for every binding whose last successful push is
older than ``push_cleanup_days`` and has no cleanup job after it, a cleanup job
(``trigger=schedule``).

New jobs are committed first and then queued through ``enqueue``; a job that could not be
queued stays queued and is closed by a later sweep as ``job_not_started``.
"""

import logging
import uuid
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import Outcome
from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.models import AuditResult, Binding, CertVersion, PushJob, Target
from app.models.push import PushJobType, PushStatus, PushTrigger
from app.push import service as svc
from app.push.queue import Enqueue
from app.push.run import BINDING_CHANGED, OBJECT_TYPE, PushDeps, finish_job, kept_push
from app.services.system_settings import load_settings

logger = logging.getLogger(__name__)

STALE_RUNNING = timedelta(minutes=30)
STALE_QUEUED = timedelta(minutes=30)
WORKER_LOST = "worker_lost"
NOT_STARTED = "job_not_started"
AUDIT_RETRY = "push.retry"
AUDIT_CLEANUP_SCHEDULE = "cleanup.schedule"
# Rows handled per run, so one run never holds many locks.
BATCH = 100


@dataclass
class SweepReport:
    lost: int = 0
    not_started: int = 0
    retried: list[uuid.UUID] = field(default_factory=list)
    retry_dropped: int = 0


async def _close_stale(deps: PushDeps, report: SweepReport) -> None:
    now = deps.clock()
    async with deps.sessionmaker() as db:
        rows = list(
            await db.scalars(
                select(PushJob)
                .where(
                    (
                        (PushJob.status == PushStatus.RUNNING)
                        & (PushJob.started_at < now - STALE_RUNNING)
                    )
                    | (
                        (PushJob.status == PushStatus.QUEUED)
                        & (PushJob.created_at < now - STALE_QUEUED)
                    )
                )
                .order_by(PushJob.created_at)
                .limit(BATCH)
                .with_for_update(skip_locked=True)
            )
        )
        for job in rows:
            if job.status is PushStatus.RUNNING:
                # Pushes and removals may have changed the device; a cleanup never changes
                # what a service uses.
                changes_device = job.job_type is not PushJobType.CLEANUP
                outcome = Outcome.UNCONFIRMED if changes_device else Outcome.FAILED_UNCHANGED
                code = WORKER_LOST
                report.lost += 1
            else:
                outcome, code = Outcome.REJECTED, NOT_STARTED
                report.not_started += 1
            logger.warning("push job %s closed by the sweep: %s", job.id, code)
            await finish_job(
                db,
                job,
                now=now,
                outcome=outcome,
                code=code,
                result=None,
                trace_id=None,
                devices=deps.devices,
            )
        await db.commit()


async def _retry_one(db: AsyncSession, deps: PushDeps, failed: PushJob) -> PushJob | str:
    """The retry job, or why there is none."""
    failed.next_retry_at = None
    target = await db.get(Target, failed.target_id, with_for_update=True)
    binding = await db.get(Binding, failed.binding_id)
    if (
        target is None
        or binding is None
        or binding.target_id != target.id
        or binding.certificate_id != failed.certificate_id
    ):
        return BINDING_CHANGED
    version = await db.get(CertVersion, failed.version_id)
    if version is None:
        return BINDING_CHANGED
    try:
        await svc.check_startable(db, deps.devices, target, binding, version, deps.clock())
        return await svc.create_job(
            db,
            target=target,
            binding=binding,
            version_id=failed.version_id,
            job_type=PushJobType.PUSH,
            trigger=PushTrigger.RETRY,
            requested_by=failed.requested_by,
            trace_id=failed.trace_id,
            retry_of=failed.id,
            attempt=failed.attempt + 1,
            accept_no_rollback=failed.accept_no_rollback,
            force=failed.force,
        )
    except svc.PushRefused as refused:
        return refused.code


async def _retry_due(deps: PushDeps, report: SweepReport) -> None:
    now = deps.clock()
    async with deps.sessionmaker() as db:
        rows = list(
            await db.scalars(
                select(PushJob)
                .where(PushJob.next_retry_at.is_not(None), PushJob.next_retry_at <= now)
                .order_by(PushJob.next_retry_at)
                .limit(BATCH)
                .with_for_update(skip_locked=True)
            )
        )
        for failed in rows:
            retry = await _retry_one(db, deps, failed)
            created = isinstance(retry, PushJob)
            details: dict[str, object] = {
                "target": failed.target_name,
                "target_id": str(failed.target_id),
                "service": failed.service,
                "scope": failed.scope,
                "binding_id": str(failed.binding_id),
                "certificate_id": str(failed.certificate_id),
                "version_id": str(failed.version_id),
                "retry_of": str(failed.id),
            }
            if isinstance(retry, PushJob):
                details["job_id"] = str(retry.id)
                report.retried.append(retry.id)
            else:
                report.retry_dropped += 1
            await append(
                db,
                AuditEntry(
                    action=AUDIT_RETRY,
                    result=AuditResult.SUCCESS if created else AuditResult.FAILURE,
                    actor_label=SYSTEM_ACTOR,
                    trace_id=failed.trace_id,
                    tenant_id=failed.tenant_id,
                    site_id=failed.site_id,
                    object_type=OBJECT_TYPE,
                    object_id=str(retry.id) if isinstance(retry, PushJob) else str(failed.id),
                    reason=None if isinstance(retry, PushJob) else retry,
                    details=details,
                ),
            )
        await db.commit()


async def sweep(deps: PushDeps, enqueue: Enqueue) -> SweepReport:
    report = SweepReport()
    await _close_stale(deps, report)
    await _retry_due(deps, report)
    for job_id in report.retried:
        await _enqueue(enqueue, job_id)
    return report


async def _enqueue(enqueue: Enqueue, job_id: uuid.UUID) -> None:
    try:
        await enqueue(job_id, None)
    except Exception as exc:
        # Stays queued; a later sweep closes it as job_not_started.
        logger.warning("push job %s not queued: %s", job_id, type(exc).__name__)


# --- delayed cleanup (M4-Q09) ---------------------------------------------------------------


async def due_cleanups(db: AsyncSession, deps: PushDeps) -> list[tuple[Binding, PushJob]]:
    """Bindings whose last successful push (``kept_push``: since M5 WP-3c also one read back
    without an SSL Check address) is older than ``push_cleanup_days`` and has no cleanup job
    after it, with that push."""
    days = (await load_settings(db)).push_cleanup_days
    cutoff = deps.clock() - timedelta(days=days)
    latest = (
        select(PushJob.binding_id, func.max(PushJob.finished_at).label("finished_at"))
        .where(PushJob.job_type == PushJobType.PUSH, kept_push())
        .group_by(PushJob.binding_id)
        .subquery()
    )
    cleanup = PushJob.__table__.alias("cleanup")
    rows = await db.execute(
        select(Binding, PushJob)
        .join(latest, latest.c.binding_id == Binding.id)
        .join(
            PushJob,
            (PushJob.binding_id == Binding.id)
            & (PushJob.finished_at == latest.c.finished_at)
            & (PushJob.job_type == PushJobType.PUSH)
            & kept_push(),
        )
        .where(
            latest.c.finished_at < cutoff,
            ~exists().where(
                cleanup.c.binding_id == Binding.id,
                cleanup.c.job_type == PushJobType.CLEANUP.value,
                cleanup.c.created_at > latest.c.finished_at,
            ),
        )
        .order_by(latest.c.finished_at)
        .limit(BATCH)
    )
    return [(binding, job) for binding, job in rows]


async def schedule_cleanups(deps: PushDeps, enqueue: Enqueue) -> list[uuid.UUID]:
    """Create (and queue) the due cleanup jobs; returns their ids."""
    created: list[uuid.UUID] = []
    async with deps.sessionmaker() as db:
        for binding, last in await due_cleanups(db, deps):
            target = await db.get(Target, binding.target_id, with_for_update=True)
            if target is None or binding.certificate_id != last.certificate_id:
                continue
            try:
                await svc.check_startable(db, deps.devices, target, binding, None, deps.clock())
                job = await svc.create_job(
                    db,
                    target=target,
                    binding=binding,
                    version_id=last.version_id,
                    job_type=PushJobType.CLEANUP,
                    trigger=PushTrigger.SCHEDULE,
                    requested_by=None,
                    trace_id=None,
                )
            except svc.PushRefused as refused:
                # Locked, busy or no longer allowed: tried again tomorrow.
                logger.info("cleanup for binding %s not started: %s", binding.id, refused.code)
                continue
            created.append(job.id)
            await append(
                db,
                AuditEntry(
                    action=AUDIT_CLEANUP_SCHEDULE,
                    result=AuditResult.SUCCESS,
                    actor_label=SYSTEM_ACTOR,
                    tenant_id=job.tenant_id,
                    site_id=job.site_id,
                    object_type=OBJECT_TYPE,
                    object_id=str(job.id),
                    details={
                        "target": job.target_name,
                        "target_id": str(job.target_id),
                        "service": job.service,
                        "scope": job.scope,
                        "binding_id": str(job.binding_id),
                        "certificate_id": str(job.certificate_id),
                        "version_id": str(job.version_id),
                        "last_push_id": str(last.id),
                    },
                ),
            )
        await db.commit()
    for job_id in created:
        await _enqueue(enqueue, job_id)
    return created
