"""Inspection API (M3 WP-4a / WP-4b): start online, file and library-version inspections, list
and read their results.

Inspections run in the worker (M3-Q01 W1) and take up to two minutes, longer than a request
may wait, so they are asynchronous (M3-Q17): the API checks permission and scope, stores one
``queued`` row per target, records ``inspection.run`` and queues the row ids; the worker stores
each report and records ``inspection.complete``. Callers poll the rows. Reads are not audited
(M1a); the fullchain download is, like the certificate downloads (M2 WP-4).

Permissions (M3-Q05): ``inspect.run`` to start, ``inspect.read`` to read. Scope (M3-Q04): see
``app.services.inspections``.
"""

import base64
import uuid
from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select, update

from app.api.deps import DB, Ctx, CurrentPrincipal, forbidden, not_found, unprocessable
from app.api.inspection_schemas import (
    BatchQueued,
    FileInspectionCreate,
    InspectionDetail,
    InspectionOptions,
    InspectionOut,
    InspectionPage,
    OnlineInspectionCreate,
    VersionInspectionCreate,
)
from app.api.routes.certificates import KEY_UPLOAD_DISABLED, Parser, _finding_out
from app.audit.auditor import ActionRecord, Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.errors import Finding, IssueCode, Severity
from app.certs.export import PublicFormat, public_file
from app.certs.inspect_file import FileOutcome, FileRequest, read_file
from app.certs.isolation import ParseFailed, ParserBusy, ParseResourceLimit
from app.certs.limits import ImportLimits
from app.certs.scope import read_filter as cert_read_filter
from app.checker.report import InspectionReport
from app.core.context import RequestContext
from app.egress.errors import EgressError
from app.models import (
    Certificate,
    CertVersion,
    InspectionKind,
    InspectionStatus,
    InspectionVerdict,
    KeyPairResult,
    ProbeResultRecord,
)
from app.services import certificates as cert_svc
from app.services import inspections as svc
from app.services.system_settings import load_settings

router = APIRouter(prefix="/api/inspections", tags=["inspections"])

P = Permission
OBJECT_TYPE = "probe_result"
FILE_REJECTED = "inspection_file_rejected"


def _out(row: ProbeResultRecord, now: datetime) -> InspectionOut:
    shown, code = svc.shown_status(row, now)
    return InspectionOut(
        id=row.id,
        batch_id=row.batch_id,
        kind=row.kind,
        target=row.target,
        certificate_id=row.certificate_id,
        version_id=row.version_id,
        tenant_id=row.tenant_id,
        site_id=row.site_id,
        status=shown,
        verdict=row.verdict,
        error_code=code,
        key_pair_result=row.key_pair_result,
        leaf_name=row.leaf_name,
        created_by=row.created_by,
        created_at=row.created_at,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def _require(principal: Principal, perm: Permission) -> None:
    if not principal.permissions() & {perm}:
        raise forbidden()


async def _load(db: DB, principal: Principal, result_id: uuid.UUID) -> ProbeResultRecord:
    row = await db.scalar(
        select(ProbeResultRecord).where(
            ProbeResultRecord.id == result_id, svc.result_filter(principal)
        )
    )
    if row is None:
        raise not_found()
    return row


@router.get("/options", response_model=InspectionOptions)
async def options(principal: CurrentPrincipal, db: DB, ctx: Ctx) -> InspectionOptions:
    _require(principal, P.INSPECT_RUN)
    settings = await load_settings(db)
    return InspectionOptions(
        wildcard_subdomains=list(settings.inspection_wildcard_subdomains),
        max_lines=svc.MAX_LINES,
        max_targets=svc.MAX_TARGETS,
        max_outstanding=svc.MAX_OUTSTANDING,
        file_max_bytes=settings.cert_import_max_bytes,
        file_max_files=settings.cert_import_max_files,
        file_max_certs=settings.cert_import_max_certs,
        private_key_upload_enabled=ctx.settings.cert_key_upload_enabled,
    )


@router.post("/online", response_model=BatchQueued, status_code=status.HTTP_202_ACCEPTED)
async def create_online(
    body: OnlineInspectionCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> BatchQueued:
    batch_id = uuid.uuid4()
    async with Auditor(ctx, principal).action(
        db, "inspection.run", object_type=OBJECT_TYPE, object_id=batch_id
    ) as rec:
        rec.details = {"kind": InspectionKind.ONLINE.value, "lines": len(body.targets)}
        _require(principal, P.INSPECT_RUN)
        try:
            owner = await svc.resolve_owner(db, principal, body.tenant_id, body.site_id)
        except svc.ScopeError as exc:
            raise HTTPException(exc.status, exc.code) from None
        rec.tenant_id, rec.site_id = owner.tenant_id, owner.site_id
        settings = await load_settings(db)
        try:
            targets = svc.expand_targets(body.targets, settings.inspection_wildcard_subdomains)
        except svc.InspectionInputError as exc:
            rec.reason = exc.code
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": exc.code, "lines": exc.lines}
            ) from None
        texts = [svc.target_text(t) for t in targets]
        rec.details["targets"] = texts
        refused = await svc.outside_scope(db, principal, owner, targets)
        if refused:
            rec.reason = "inspection_target_not_allowed"
            rec.details["refused"] = refused
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"code": "inspection_target_not_allowed", "targets": refused},
            )
        await _check_outstanding(db, principal, len(targets))
        rows = [
            ProbeResultRecord(
                tenant_id=owner.tenant_id,
                site_id=owner.site_id,
                batch_id=batch_id,
                kind=InspectionKind.ONLINE,
                target=text,
                status=InspectionStatus.QUEUED,
                created_by=principal.user_id,
            )
            for text in texts
        ]
        await _queue(ctx, rec, batch_id, rows)
    return await _batch(db, batch_id)


async def _check_outstanding(db: DB, principal: Principal, adding: int) -> None:
    now = datetime.now(UTC)
    if await svc.outstanding(db, principal.user_id, now) + adding > svc.MAX_OUTSTANDING:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "inspection_queue_full")


async def _queue(
    ctx: RequestContext, rec: ActionRecord, batch_id: uuid.UUID, rows: list[ProbeResultRecord]
) -> None:
    """Store the rows (committed before queueing, so the worker always finds them) and queue
    their ids. Raises 503 when the queue is down, after failing the rows."""
    async with ctx.sessionmaker() as s:
        s.add_all(rows)
        await s.commit()
        ids = [row.id for row in rows]
    rec.details["ids"] = [str(i) for i in ids]
    try:
        for result_id in ids:
            await ctx.egress.enqueue_inspection(result_id, ctx.trace_id)
    except EgressError as exc:
        # Rows not handed to the worker fail at once instead of waiting to read as lost.
        async with ctx.sessionmaker() as s:
            await s.execute(
                update(ProbeResultRecord)
                .where(
                    ProbeResultRecord.batch_id == batch_id,
                    ProbeResultRecord.status == InspectionStatus.QUEUED,
                )
                .values(
                    status=InspectionStatus.FAILED,
                    error_code=exc.code,
                    finished_at=datetime.now(UTC),
                )
            )
            await s.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None


async def _batch(db: DB, batch_id: uuid.UUID) -> BatchQueued:
    rows = (
        await db.scalars(
            select(ProbeResultRecord)
            .where(ProbeResultRecord.batch_id == batch_id)
            .order_by(ProbeResultRecord.id)
        )
    ).all()
    now = datetime.now(UTC)
    return BatchQueued(batch_id=batch_id, items=[_out(row, now) for row in rows])


def _file_rejected(findings: tuple[Finding, ...]) -> HTTPException:
    """422 with the import's finding codes (fixed codes and numbers only)."""
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        {
            "code": FILE_REJECTED,
            "findings": [_finding_out(f).model_dump() for f in findings],
        },
    )


@router.post("/file", response_model=BatchQueued, status_code=status.HTTP_202_ACCEPTED)
async def create_file(
    body: FileInspectionCreate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    parser: Parser,
) -> BatchQueued:
    """Inspect certificates from a file (M3 WP-4b). The file is read in the isolated parser;
    only the public certificates and whether the key matches are kept (never the key or the
    password)."""
    batch_id = uuid.uuid4()
    async with Auditor(ctx, principal).action(
        db, "inspection.run", object_type=OBJECT_TYPE, object_id=batch_id
    ) as rec:
        rec.details = {"kind": InspectionKind.FILE.value, "files": len(body.files)}
        _require(principal, P.INSPECT_RUN)
        try:
            owner = await svc.resolve_owner(db, principal, body.tenant_id, body.site_id)
        except svc.ScopeError as exc:
            raise HTTPException(exc.status, exc.code) from None
        rec.tenant_id, rec.site_id = owner.tenant_id, owner.site_id
        await _check_outstanding(db, principal, 1)
        request = FileRequest(
            files=body.file_bytes(),
            password=body.password_text(),
            limits=ImportLimits.from_settings(await load_settings(db)),
        )
        try:
            outcome: FileOutcome = await parser.run(read_file, request)
        except ParserBusy:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "import_busy") from None
        except ParseResourceLimit:
            raise _file_rejected(
                (Finding(IssueCode.PARSE_RESOURCE_LIMIT, Severity.REJECT),)
            ) from None
        except ParseFailed:
            raise _file_rejected((Finding(IssueCode.UNPARSEABLE, Severity.REJECT),)) from None
        # Not "has_key"-like names: audit details mask every key containing "key" (M1d).
        rec.details.update(
            formats=list(outcome.formats),
            findings=[f.code.value for f in outcome.findings],
            certificates=len(outcome.certificates),
        )
        if outcome.has_private_key and not ctx.settings.cert_key_upload_enabled:
            raise unprocessable(KEY_UPLOAD_DISABLED)
        if not outcome.certificates:
            raise _file_rejected(outcome.findings)
        pairing = (
            None
            if outcome.key_matches is None
            else KeyPairResult.MATCH
            if outcome.key_matches
            else KeyPairResult.MISMATCH
        )
        rec.details["pairing"] = None if pairing is None else pairing.value
        row = ProbeResultRecord(
            tenant_id=owner.tenant_id,
            site_id=owner.site_id,
            batch_id=batch_id,
            kind=InspectionKind.FILE,
            input_der=list(outcome.certificates),
            key_pair_result=pairing,
            status=InspectionStatus.QUEUED,
            created_by=principal.user_id,
        )
        await _queue(ctx, rec, batch_id, [row])
    return await _batch(db, batch_id)


@router.post("/version", response_model=BatchQueued, status_code=status.HTTP_202_ACCEPTED)
async def create_version(
    body: VersionInspectionCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> BatchQueued:
    """Inspect a library version's leaf and chain (M3 WP-4b). The certificate must be readable
    with both ``cert.read`` and ``inspect.run``; the result belongs to its tenant."""
    batch_id = uuid.uuid4()
    async with Auditor(ctx, principal).action(
        db, "inspection.run", object_type=OBJECT_TYPE, object_id=batch_id
    ) as rec:
        rec.details = {
            "kind": InspectionKind.VERSION.value,
            "certificate_id": str(body.certificate_id),
            "version_id": str(body.version_id),
        }
        _require(principal, P.INSPECT_RUN)
        cert = await db.scalar(
            select(Certificate).where(
                Certificate.id == body.certificate_id,
                cert_read_filter(principal, P.CERT_READ),
                cert_read_filter(principal, P.INSPECT_RUN),
            )
        )
        if cert is None:
            raise not_found()
        rec.tenant_id = cert.tenant_id
        version = await db.scalar(
            select(CertVersion).where(
                CertVersion.id == body.version_id, CertVersion.certificate_id == cert.id
            )
        )
        if version is None:
            raise not_found()
        try:
            owner = await svc.resolve_owner(db, principal, cert.tenant_id, body.site_id)
        except svc.ScopeError as exc:
            raise HTTPException(exc.status, exc.code) from None
        rec.site_id = owner.site_id
        linked = await cert_svc.site_ids_of(db, cert.id)
        if owner.site_id is not None and linked and owner.site_id not in linked:
            raise unprocessable("certificate_not_in_site")
        await _check_outstanding(db, principal, 1)
        row = ProbeResultRecord(
            tenant_id=owner.tenant_id,
            site_id=owner.site_id,
            batch_id=batch_id,
            kind=InspectionKind.VERSION,
            certificate_id=cert.id,
            version_id=version.id,
            status=InspectionStatus.QUEUED,
            created_by=principal.user_id,
        )
        await _queue(ctx, rec, batch_id, [row])
    return await _batch(db, batch_id)


@router.get("", response_model=InspectionPage)
async def list_inspections(
    principal: CurrentPrincipal,
    db: DB,
    batch_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    kind: InspectionKind | None = None,
    verdict: InspectionVerdict | None = None,
    statuses: Annotated[list[InspectionStatus] | None, Query(alias="status")] = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> InspectionPage:
    _require(principal, P.INSPECT_READ)
    conditions = [svc.result_filter(principal)]
    if batch_id is not None:
        conditions.append(ProbeResultRecord.batch_id == batch_id)
    if tenant_id is not None:
        conditions.append(ProbeResultRecord.tenant_id == tenant_id)
    if site_id is not None:
        conditions.append(ProbeResultRecord.site_id == site_id)
    if kind is not None:
        conditions.append(ProbeResultRecord.kind == kind)
    if verdict is not None:
        conditions.append(ProbeResultRecord.verdict == verdict)
    if statuses:
        # Stored statuses; a lost row still reads as failed in the answer.
        conditions.append(ProbeResultRecord.status.in_(statuses))
    if created_after is not None:
        conditions.append(ProbeResultRecord.created_at >= created_after)
    if created_before is not None:
        conditions.append(ProbeResultRecord.created_at < created_before)
    total = await db.scalar(select(func.count()).select_from(ProbeResultRecord).where(*conditions))
    rows = await db.scalars(
        select(ProbeResultRecord)
        .where(*conditions)
        .order_by(ProbeResultRecord.created_at.desc(), ProbeResultRecord.id.desc())
        .limit(limit)
        .offset(offset)
    )
    now = datetime.now(UTC)
    return InspectionPage(items=[_out(row, now) for row in rows], total=int(total or 0))


@router.get("/{result_id}", response_model=InspectionDetail)
async def get_inspection(
    result_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> InspectionDetail:
    _require(principal, P.INSPECT_READ)
    row = await _load(db, principal, result_id)
    report = None if row.report is None else InspectionReport.from_payload(row.report)
    return InspectionDetail(**_out(row, datetime.now(UTC)).model_dump(), report=report)


@router.get("/{result_id}/fullchain")
async def download_fullchain(
    result_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    ip: Annotated[str | None, Query(max_length=45)] = None,
) -> Response:
    """The expected chain in the right order (leaf and intermediates, no root) of one address
    (the first with a chain when ``ip`` is omitted), as PEM: what the server should send."""
    async with Auditor(ctx, principal).action(
        db, "inspection.fullchain_download", object_type=OBJECT_TYPE, object_id=result_id
    ) as rec:
        _require(principal, P.INSPECT_READ)
        row = await _load(db, principal, result_id)
        rec.tenant_id, rec.site_id = row.tenant_id, row.site_id
        if row.report is None:
            raise not_found()
        report = InspectionReport.from_payload(row.report)
        address = next(
            (a for a in report.addresses if a.expected_chain and (ip is None or a.ip == ip)),
            None,
        )
        if address is None:
            raise not_found()
        der = {c.sha256: base64.b64decode(c.der_b64) for c in address.certificates}
        chain = [e for e in address.expected_chain if e.role != "root" and e.sha256 in der]
        if not chain or chain[0].role != "leaf":
            raise not_found()
        rec.details = {"ip": address.ip, "certificates": [e.sha256 for e in chain]}
        file = public_file(
            PublicFormat.FULLCHAIN, der[chain[0].sha256], [der[e.sha256] for e in chain[1:]]
        )
    host = (report.host or "inspection").replace("*", "_")
    filename = f"{host}{file.suffix}"
    return Response(
        content=file.data,
        media_type=file.media_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
