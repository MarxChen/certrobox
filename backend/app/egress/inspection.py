"""Inspections, run by the worker (M3 WP-3b / WP-4a / WP-4b, 02 section 5.2).

Online: probe, complete missing intermediates through AIA, judge with the platforms' active
trust stores, check revocation. File and version: the same without the probe, on the uploaded
certificates or on a library version's leaf and chain (public certificates only).

The queue carries only the id of a ``probe_result`` row the API created (and the request's
trace id): targets and certificates stay in the database. The worker parses the target again
and applies the address guard to every connection (probe, AIA, OCSP, CRL), stores the report
in the row and records ``inspection.complete`` in the audit log (success or failure).
"""

import asyncio
import logging
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.certs.parse import fingerprint
from app.checker import evaluate_certificates, evaluate_probe
from app.checker.certs import leaf_name
from app.checker.evaluate import apply_revocation, revocation_pairs
from app.checker.order import MISSING_INTERMEDIATE
from app.checker.policy import Policy, apply_policies
from app.checker.report import InspectionReport
from app.checker.trust import PlatformStore
from app.egress import aia, revocation
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.egress.jobs import EgressDeps, run_probe
from app.models import (
    AuditResult,
    CertVersion,
    InspectionKind,
    InspectionStatus,
    InspectionVerdict,
    KeyPairResult,
    ProbeResultRecord,
    ReplacementPolicy,
)
from app.models.inspection import LEAF_NAME_MAX
from app.probe import ProbeResult, tls
from app.probe.target import TARGET_MAX
from app.services import inspections as svc
from app.truststore.anchors import active_stores

logger = logging.getLogger(__name__)

# Probe (its own deadline), AIA completion, revocation, and a little for the judging.
DEADLINE_SECONDS = tls.DEADLINE_SECONDS + aia.JOB_SECONDS + revocation.JOB_SECONDS + 10
TIMEOUT = "egress_timeout"
# An unexpected error in the worker (logged with its type only).
INTERNAL_ERROR = "inspection_error"
# A version inspection whose version was deleted before the worker took it.
VERSION_GONE = "inspection_version_not_found"
TRACE_ID_MAX = 64
AUDIT_ACTION = "inspection.complete"
OBJECT_TYPE = "probe_result"


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(max_length=TARGET_MAX)
    # The tenant's expiry threshold (Q-27), decided by the API; None: no expiry warning.
    expiring_within_days: int | None = Field(default=None, ge=1, le=365)


class StoredRequest(BaseModel):
    """What goes over the queue: the row to complete and the request's trace id."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    trace_id: str | None = Field(default=None, max_length=TRACE_ID_MAX)


async def _complete(
    deps: EgressDeps, report: InspectionReport
) -> dict[str, list[x509.Certificate]]:
    """AIA downloads for the addresses whose chain does not reach a root (one download per
    distinct top certificate)."""
    tops: dict[str, x509.Certificate] = {}
    wanted: dict[str, str] = {}
    for address in report.addresses:
        if not any(f.code == MISSING_INTERMEDIATE for f in address.findings):
            continue
        pairs = revocation_pairs(address)
        if not pairs:
            continue
        top = pairs[-1][0]
        tops.setdefault(fingerprint(top), top)
        wanted[address.ip or ""] = fingerprint(top)
    found: dict[str, list[x509.Certificate]] = {}
    for fp, top in tops.items():
        result = await aia.fetch_issuers(top, settings=deps.settings, resolver=deps.resolver)
        found[fp] = list(result.certificates)
    return {ip: found[fp] for ip, fp in wanted.items() if found.get(fp)}


Judge = Callable[[Mapping[str, Sequence[x509.Certificate]]], InspectionReport]


async def _judge_completed(deps: EgressDeps, judge: Judge, now: datetime) -> InspectionReport:
    """Judge, complete missing intermediates through AIA and judge again, then add the
    revocation results (shared by every kind of inspection)."""
    report = judge({})
    completed = await _complete(deps, report)
    if completed:
        report = judge(completed)
    chains = {a.ip or "": revocation_pairs(a) for a in report.addresses if a.expected_chain}
    results = await revocation.check_chains(
        chains, settings=deps.settings, resolver=deps.resolver, now=now
    )
    return apply_revocation(report, results)


async def _stores(deps: EgressDeps) -> list[PlatformStore]:
    async with deps.sessionmaker() as db:
        return list(await active_stores(db))


async def inspect(deps: EgressDeps, req: InspectRequest) -> InspectionReport:
    probe = ProbeResult.from_payload(await run_probe(deps, {"target": req.target}))
    stores = await _stores(deps)
    now = datetime.now(UTC)
    return await _judge_completed(
        deps,
        lambda completed: evaluate_probe(
            probe,
            stores=stores,
            now=now,
            expiring_within_days=req.expiring_within_days,
            completed=completed,
        ),
        now,
    )


async def inspect_certificates(
    deps: EgressDeps,
    certificates: Sequence[x509.Certificate],
    *,
    key_matches: bool | None,
    expiring_within_days: int | None,
) -> InspectionReport:
    """File and version inspections (M3 WP-4b): the certificates in the order given, no
    hostname; AIA completion and revocation as for an online inspection."""
    stores = await _stores(deps)
    now = datetime.now(UTC)
    return await _judge_completed(
        deps,
        lambda completed: evaluate_certificates(
            certificates,
            stores=stores,
            now=now,
            expiring_within_days=expiring_within_days,
            key_matches=key_matches,
            # A file report has one address, without an ip.
            completed=completed.get("", ()),
        ),
        now,
    )


async def run_inspect(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Job entry point: returns ``InspectionReport`` as JSON. Raises EgressError(code)."""
    try:
        req = InspectRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with asyncio.timeout(DEADLINE_SECONDS):
        report = await inspect(deps, req)
    return report.to_payload()


@dataclass(frozen=True)
class _Job:
    """What a stored row asks for, read while the row is locked."""

    kind: InspectionKind
    days: int
    target: str | None = None
    # File: the uploaded certificates; version: the version's leaf and chain.
    certificates: tuple[bytes, ...] = ()
    key_matches: bool | None = None
    # Replacement policies to apply (WP-5): the owner tenant's and the platform's, enabled.
    policies: tuple[Policy, ...] = ()


async def _policies_for(db: AsyncSession, tenant_id: uuid.UUID | None) -> tuple[Policy, ...]:
    """Enabled platform policies, plus the tenant's when the result belongs to a tenant."""
    level: ColumnElement[bool] = ReplacementPolicy.tenant_id.is_(None)
    if tenant_id is not None:
        level = or_(level, ReplacementPolicy.tenant_id == tenant_id)
    rows = await db.scalars(
        select(ReplacementPolicy)
        .where(ReplacementPolicy.enabled.is_(True), level)
        .order_by(ReplacementPolicy.name, ReplacementPolicy.id)
    )
    return tuple(policy_of(row) for row in rows)


def policy_of(row: ReplacementPolicy) -> Policy:
    def certs(ders: list[bytes]) -> list[x509.Certificate]:
        return [x509.load_der_x509_certificate(d) for d in ders]

    return Policy.of(
        id=str(row.id),
        name=row.name,
        new=certs(row.new_intermediates),
        old=certs(row.old_intermediates),
        expected_chain=None if row.expected_chain is None else certs(row.expected_chain),
        issued_after=row.issued_after,
    )


async def _job_of(db: AsyncSession, row: ProbeResultRecord) -> _Job:
    job = await _target_of(db, row)
    return replace(job, policies=await _policies_for(db, row.tenant_id))


async def _target_of(db: AsyncSession, row: ProbeResultRecord) -> _Job:
    days = await svc.expiring_days(db, row.tenant_id)
    if row.kind == InspectionKind.ONLINE:
        return _Job(row.kind, days, target=row.target)
    if row.kind == InspectionKind.FILE:
        matches = (
            None if row.key_pair_result is None else row.key_pair_result == KeyPairResult.MATCH
        )
        return _Job(row.kind, days, certificates=tuple(row.input_der or ()), key_matches=matches)
    version = None
    if row.version_id is not None:
        version = await db.scalar(
            select(CertVersion).where(
                CertVersion.id == row.version_id,
                CertVersion.certificate_id == row.certificate_id,
                CertVersion.tenant_id == row.tenant_id,
            )
        )
    if version is None:  # deleted after the inspection was queued
        return _Job(row.kind, days)
    return _Job(row.kind, days, certificates=(version.leaf_der, *version.chain_der))


async def _run(deps: EgressDeps, job: _Job) -> InspectionReport:
    async with asyncio.timeout(DEADLINE_SECONDS):
        if job.kind == InspectionKind.ONLINE:
            if job.target is None:
                raise EgressError(EGRESS_NOT_ALLOWED)
            report = await inspect(
                deps, InspectRequest(target=job.target, expiring_within_days=job.days)
            )
        else:
            if not job.certificates:
                raise EgressError(VERSION_GONE)
            certificates = [x509.load_der_x509_certificate(der) for der in job.certificates]
            report = await inspect_certificates(
                deps, certificates, key_matches=job.key_matches, expiring_within_days=job.days
            )
    return apply_policies(report, job.policies)


async def run_stored(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Job entry point: complete one ``probe_result`` row. Never raises for the inspection's
    own failures: they are stored in the row (and audited)."""
    try:
        req = StoredRequest.model_validate(payload)
    except ValueError:
        logger.warning("inspection job with an invalid payload ignored")
        return {"status": "invalid"}

    now = datetime.now(UTC)
    async with deps.sessionmaker() as db:
        row = await db.get(ProbeResultRecord, req.id, with_for_update=True)
        if row is None or row.status != InspectionStatus.QUEUED:
            return {"status": "skipped"}
        if svc.is_lost(row, now):
            # Older than the API waits for: the request reads as lost already.
            return {"status": await _finish(db, row, req, report=None, code=svc.LOST)}
        row.status = InspectionStatus.RUNNING
        row.started_at = now
        job = await _job_of(db, row)
        await db.commit()

    report: InspectionReport | None = None
    code: str | None = None
    try:
        report = await _run(deps, job)
    except EgressError as exc:
        code = exc.code
    except TimeoutError:
        code = TIMEOUT
    except Exception as exc:
        logger.error("inspection %s failed: %s", req.id, type(exc).__name__)
        code = INTERNAL_ERROR

    async with deps.sessionmaker() as db:
        row = await db.get(ProbeResultRecord, req.id, with_for_update=True)
        if row is None:  # deleted meanwhile (its Site or tenant was removed)
            return {"status": "skipped"}
        return {"status": await _finish(db, row, req, report=report, code=code)}


async def _finish(
    db: AsyncSession,
    row: ProbeResultRecord,
    req: StoredRequest,
    *,
    report: InspectionReport | None,
    code: str | None,
) -> str:
    """Store the outcome and its audit record, commit; returns the final status."""
    row.finished_at = datetime.now(UTC)
    if report is not None:
        row.status = InspectionStatus.DONE
        row.verdict = InspectionVerdict(report.verdict)
        row.report = report.to_payload()
        name = leaf_name(report)
        row.leaf_name = name[:LEAF_NAME_MAX] if name else None
        row.error_code = None
    else:
        row.status = InspectionStatus.FAILED
        row.error_code = (code or INTERNAL_ERROR)[:64]
    details: dict[str, Any] = {
        "kind": row.kind.value,
        "target": row.target,
        "certificate_id": None if row.certificate_id is None else str(row.certificate_id),
        "version_id": None if row.version_id is None else str(row.version_id),
        "batch_id": None if row.batch_id is None else str(row.batch_id),
        "requested_by": None if row.created_by is None else str(row.created_by),
    }
    if row.verdict is not None:
        details["verdict"] = row.verdict.value
    await append(
        db,
        AuditEntry(
            action=AUDIT_ACTION,
            result=AuditResult.SUCCESS if report is not None else AuditResult.FAILURE,
            actor_label=SYSTEM_ACTOR,
            trace_id=req.trace_id,
            tenant_id=row.tenant_id,
            site_id=row.site_id,
            object_type=OBJECT_TYPE,
            object_id=str(row.id),
            reason=row.error_code,
            details=details,
        ),
    )
    status = row.status.value
    await db.commit()
    return status
