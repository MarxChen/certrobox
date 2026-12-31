"""Checks before a push, cleanup or remove job may start, and creating its ``push_job`` row.

The API ("push now", "delete the binding and remove the certificate from the device"), the
worker's automatic retry (W2-d) and the scheduled cleanup (M4-Q09) all go through
``create_job``; the worker checks again when it takes the job (the target may
have been locked or changed meanwhile).
"""

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.devices import DeviceDefinition, DeviceRegistry
from app.models import (
    Binding,
    CertificateSite,
    CertVersion,
    PushJob,
    PushJobType,
    PushStatus,
    PushTrigger,
    Target,
)
from app.models.push import ACTIVE

TARGET_LOCKED = "target_locked"
KIND_UNKNOWN = "target_kind_unknown"
CREDENTIAL_MISSING = "target_credential_missing"
OUT_OF_SCOPE = "binding_certificate_out_of_scope"
VERSION_EXPIRED = "push_version_expired"
IN_PROGRESS = "push_in_progress"
# WP-7: the device has no factory default registered for this service (and, since M5 WP-2b,
# cannot delete an unused certificate from it either).
REMOVE_UNSUPPORTED = "remove_unsupported"


class PushRefused(Exception):
    """The job cannot start; ``conflict`` tells the API to answer 409 rather than 422."""

    def __init__(self, code: str, *, conflict: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.conflict = conflict


async def certificate_fits_site(
    db: AsyncSession, certificate_id: uuid.UUID, site_id: uuid.UUID
) -> bool:
    """W2-b: shared by the whole tenant (no Site) or linked to ``site_id``."""
    sites = set(
        await db.scalars(
            select(CertificateSite.site_id).where(CertificateSite.certificate_id == certificate_id)
        )
    )
    return not sites or site_id in sites


def removable(definition: DeviceDefinition, service: str) -> bool:
    """A certificate can be taken off ``service``: by binding its factory object (WP-7), or by
    deleting it when nothing on the device uses it (M5 WP-2b, W2b-b)."""
    return service in definition.factory_objects or service in definition.remove_when_unused


async def active_job(db: AsyncSession, target_id: uuid.UUID) -> PushJob | None:
    return await db.scalar(
        select(PushJob).where(PushJob.target_id == target_id, PushJob.status.in_(ACTIVE))
    )


async def check_startable(
    db: AsyncSession,
    devices: DeviceRegistry,
    target: Target,
    binding: Binding,
    version: CertVersion | None,
    now: datetime,
    *,
    job_type: PushJobType = PushJobType.PUSH,
) -> None:
    """Raise ``PushRefused`` unless a job for ``binding`` may start now. ``version`` is the
    version to push (None for a cleanup or a removal)."""
    if target.locked_at is not None:
        raise PushRefused(TARGET_LOCKED, conflict=True)
    definition = devices.get(target.kind)
    if definition is None:
        raise PushRefused(KIND_UNKNOWN)
    if target.credential_enc is None:
        raise PushRefused(CREDENTIAL_MISSING)
    if job_type is PushJobType.REMOVE:
        # Taking a certificate off a device is allowed even when it is no longer shared with
        # the target's Site (W2-b only limits what may be pushed).
        if not removable(definition, binding.service):
            raise PushRefused(REMOVE_UNSUPPORTED)
    elif not await certificate_fits_site(db, binding.certificate_id, target.site_id):
        raise PushRefused(OUT_OF_SCOPE)
    if version is not None and version.not_after <= now:
        raise PushRefused(VERSION_EXPIRED)
    if await active_job(db, target.id) is not None:
        raise PushRefused(IN_PROGRESS, conflict=True)


async def create_job(
    db: AsyncSession,
    *,
    target: Target,
    binding: Binding,
    version_id: uuid.UUID,
    job_type: PushJobType,
    trigger: PushTrigger,
    requested_by: uuid.UUID | None,
    trace_id: str | None,
    retry_of: uuid.UUID | None = None,
    attempt: int = 1,
    accept_no_rollback: bool = False,
    force: bool = False,
) -> PushJob:
    """Insert a queued job (flushed, not committed). A concurrent job for the same target
    trips the partial unique index: ``PushRefused(push_in_progress)``."""
    job = PushJob(
        tenant_id=target.tenant_id,
        site_id=target.site_id,
        job_type=job_type,
        target_id=target.id,
        binding_id=binding.id,
        target_name=target.name,
        target_kind=target.kind,
        service=binding.service,
        scope=dict(binding.scope),
        certificate_id=binding.certificate_id,
        version_id=version_id,
        status=PushStatus.QUEUED,
        trigger=trigger,
        requested_by=requested_by,
        retry_of=retry_of,
        attempt=attempt,
        trace_id=trace_id,
        accept_no_rollback=accept_no_rollback,
        force=force,
    )
    try:
        async with db.begin_nested():
            db.add(job)
            await db.flush()
    except IntegrityError:
        raise PushRefused(IN_PROGRESS, conflict=True) from None
    await db.refresh(job)
    return job
