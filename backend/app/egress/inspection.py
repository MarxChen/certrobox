"""Inspections, run by the worker (M3 WP-3b / WP-4a, 02 section 5.2): probe, complete missing
intermediates through AIA, judge with the platforms' active trust stores, check revocation.

The queue carries only the id of a ``probe_result`` row the API created (and the request's
trace id): targets stay in the database. The worker parses the target again and applies the
address guard to every connection (probe, AIA, OCSP, CRL), stores the report in the row and
records ``inspection.complete`` in the audit log (success or failure).
"""

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.certs.parse import fingerprint
from app.checker import evaluate_probe
from app.checker.evaluate import apply_revocation, revocation_pairs
from app.checker.order import MISSING_INTERMEDIATE
from app.checker.report import InspectionReport
from app.egress import aia, revocation
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.egress.jobs import EgressDeps, run_probe
from app.models import (
    AuditResult,
    InspectionKind,
    InspectionStatus,
    InspectionVerdict,
    ProbeResultRecord,
)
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


async def inspect(deps: EgressDeps, req: InspectRequest) -> InspectionReport:
    probe = ProbeResult.from_payload(await run_probe(deps, {"target": req.target}))
    async with deps.sessionmaker() as db:
        stores = await active_stores(db)
    now = datetime.now(UTC)
    report = evaluate_probe(
        probe, stores=stores, now=now, expiring_within_days=req.expiring_within_days
    )
    completed = await _complete(deps, report)
    if completed:
        report = evaluate_probe(
            probe,
            stores=stores,
            now=now,
            expiring_within_days=req.expiring_within_days,
            completed=completed,
        )
    chains = {a.ip or "": revocation_pairs(a) for a in report.addresses if a.expected_chain}
    results = await revocation.check_chains(
        chains, settings=deps.settings, resolver=deps.resolver, now=now
    )
    return apply_revocation(report, results)


async def run_inspect(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Job entry point: returns ``InspectionReport`` as JSON. Raises EgressError(code)."""
    try:
        req = InspectRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with asyncio.timeout(DEADLINE_SECONDS):
        report = await inspect(deps, req)
    return report.to_payload()


async def _run(deps: EgressDeps, kind: InspectionKind, target: str | None, days: int) -> Any:
    if kind != InspectionKind.ONLINE or target is None:
        # File and version inspections arrive with WP-4b.
        raise EgressError(EGRESS_NOT_ALLOWED)
    async with asyncio.timeout(DEADLINE_SECONDS):
        return await inspect(deps, InspectRequest(target=target, expiring_within_days=days))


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
        kind, target = row.kind, row.target
        days = await svc.expiring_days(db, row.tenant_id)
        await db.commit()

    report: InspectionReport | None = None
    code: str | None = None
    try:
        report = await _run(deps, kind, target, days)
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
        row.error_code = None
    else:
        row.status = InspectionStatus.FAILED
        row.error_code = (code or INTERNAL_ERROR)[:64]
    details: dict[str, Any] = {
        "kind": row.kind.value,
        "target": row.target,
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
