"""Self-signed certificates and CSRs (M2 WP-6).

Decisions (docs/decisions.md, "M2 WP-6"): M2-Q12b S1 limits what a self-signed certificate may
contain (``app.certs.issue``); M2-Q12a R1 makes every CSR belong to one certificate, at most one
pending per certificate, paired when the signed certificate is uploaded as a new version
(``POST /api/certificates/{id}/versions``). M2-Q02: creating either needs ``cert.write`` with
the same scope rules as an import; listing and downloading CSRs need ``cert.read``.

Keys are generated in the parsing child process (never in the worker: its queue would hold the
key) and go straight to ``app.vault``. They are created by the platform, not uploaded, so the
private key upload switch (``CRX_CERT_KEY_UPLOAD_ENABLED``, M2-Q13) does not apply; their
download stays under ``CRX_CERT_KEY_DOWNLOAD_ENABLED``. Each action is audited once per Site of
the certificate (Q-33 B); audit details never hold a key or the CSR itself.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Response, status

from app.api.cert_schemas import (
    CsrCertificateCreate,
    CsrOut,
    CsrResult,
    CsrSpec,
    ImportResult,
    SelfSignedCreate,
    SelfSignedSpec,
    _NewCertificate,
)
from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.routes.certificates import (
    Parser,
    _audit_version,
    _certificate_out,
    _current,
    _file_response,
    _finding_out,
    _load,
    _make_first_current,
    _rejected,
    _resolve_tenant,
    _vault,
    _version_out,
)
from app.audit.auditor import ActionRecord, Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs import issue
from app.certs.export import ExportFile
from app.certs.isolation import (
    CertParser,
    ImportOutcome,
    ParseFailed,
    ParserBusy,
    ParseResourceLimit,
)
from app.certs.limits import ImportLimits
from app.certs.scope import can_change
from app.models import Certificate, CertSource, CertVersion, CsrRequest, CsrStatus
from app.services import certificates as svc
from app.services import csr as csr_svc
from app.services.system_settings import load_settings
from app.vault import Vault

router = APIRouter(prefix="/api/certificates", tags=["certificates"])
P = Permission

ISSUE_FAILED = "issue_failed"


def _csr_out(row: CsrRequest) -> CsrOut:
    return CsrOut(
        id=row.id,
        certificate_id=row.certificate_id,
        algorithm=str(row.algorithm),
        subject_dn=row.subject_dn,
        san=row.san,
        public_key_sha256=row.public_key_sha256,
        status=str(row.status),
        version_id=row.version_id,
        created_by=row.created_by,
        created_at=row.created_at,
        closed_at=row.closed_at,
    )


def _check(request: issue.IssueRequest, *, certificate: bool) -> None:
    try:
        issue.check(request, certificate=certificate)
    except issue.IssueError as exc:
        raise unprocessable(exc.code) from None


async def _generate(parser: CertParser, work: Callable[[Any], Any], payload: object) -> Any:
    """Run ``work`` in the parsing child process (key generation)."""
    try:
        return await parser.run(work, payload)
    except ParserBusy:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "import_busy") from None
    except (ParseResourceLimit, ParseFailed):
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, ISSUE_FAILED) from None


def _audit_spec(rec: ActionRecord, request: issue.IssueRequest, *, certificate: bool) -> None:
    # Not "key_type": audit details mask every key containing the word "key" (M1d).
    rec.details.update(algorithm=request.algorithm.value, san_count=len(request.san))
    if certificate:
        rec.details.update(
            validity_days=request.validity_days, eku=[u.value for u in request.usages]
        )


async def _new_certificate(
    db: DB, principal: Principal, body: _NewCertificate, rec: ActionRecord
) -> tuple[uuid.UUID, list[uuid.UUID]]:
    """Tenant and Sites of a new certificate, with the same checks as an import."""
    tenant_id = await _resolve_tenant(db, principal, body.tenant_id)
    rec.tenant_id = tenant_id
    if not await svc.tenant_has_sites(db, tenant_id, body.site_ids):
        raise unprocessable("unknown_site")
    site_ids = sorted(set(body.site_ids), key=str)
    rec.site_ids = site_ids
    if not can_change(principal, P.CERT_WRITE, tenant_id, site_ids):
        raise forbidden()
    if await svc.name_taken(db, tenant_id, body.name):
        raise conflict("certificate_name_taken")
    return tenant_id, site_ids


async def _insert_certificate(
    db: DB, body: _NewCertificate, tenant_id: uuid.UUID, site_ids: list[uuid.UUID]
) -> Certificate:
    cert = Certificate(
        tenant_id=tenant_id,
        name=body.name,
        tags=list(dict.fromkeys(body.tags)),
        expiry_notify_days=body.expiry_notify_days,
    )
    db.add(cert)
    await db.flush()
    await svc.replace_sites(db, cert, site_ids)
    return cert


async def _load_for_change(
    db: DB, principal: Principal, certificate_id: uuid.UUID, rec: ActionRecord
) -> tuple[Certificate, list[uuid.UUID]]:
    cert = await _load(db, principal, certificate_id, lock=True)
    rec.tenant_id = cert.tenant_id
    site_ids = await svc.site_ids_of(db, cert.id)
    rec.site_ids = site_ids
    if not can_change(principal, P.CERT_WRITE, cert.tenant_id, site_ids):
        raise forbidden()
    return cert, site_ids


async def _self_signed(
    db: DB,
    parser: CertParser,
    spec: SelfSignedSpec,
    rec: ActionRecord,
    *,
    tenant_id: uuid.UUID,
    own_threshold: int | None,
) -> ImportOutcome:
    request = spec.issue_request()
    _audit_spec(rec, request, certificate=True)
    _check(request, certificate=True)
    outcome: ImportOutcome = await _generate(
        parser,
        issue.self_signed,
        issue.SelfSignedRequest(
            issue=request,
            now=datetime.now(UTC),
            expiring_within_days=await svc.expiry_threshold(db, tenant_id, own_threshold),
            limits=ImportLimits.from_settings(await load_settings(db)),
        ),
    )
    rec.details["findings"] = [f.code.value for f in outcome.findings]
    # Generated with its key, so an accepted outcome always carries it.
    if not outcome.accepted or outcome.private_key_der is None or outcome.leaf_der is None:
        raise _rejected(outcome.findings)
    return outcome


def _self_signed_version(
    vault: Vault, outcome: ImportOutcome, cert: Certificate, version_id: uuid.UUID, no: int
) -> CertVersion:
    if outcome.private_key_der is None:
        raise ValueError("self-signed outcome without its key")
    return svc.version_from(
        outcome,
        version_id=version_id,
        certificate=cert,
        version_no=no,
        private_key_enc=svc.seal_key(vault, cert.tenant_id, version_id, outcome.private_key_der),
        key_reused=False,
        source=CertSource.SELF_SIGNED,
    )


async def _new_csr(
    db: DB, vault: Vault, parser: CertParser, cert: Certificate, spec: CsrSpec, principal: Principal
) -> CsrRequest:
    generated: issue.CsrOutcome = await _generate(parser, issue.csr, spec.issue_request())
    return await csr_svc.create(db, vault, cert, spec.algorithm, generated, principal.user_id)


# --- self-signed -----------------------------------------------------------------------------


@router.post("/self-signed", response_model=ImportResult, status_code=status.HTTP_201_CREATED)
async def create_self_signed(
    body: SelfSignedCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx, parser: Parser
) -> ImportResult:
    """A new certificate whose first version is self-signed (current automatically)."""
    async with Auditor(ctx, principal).action(
        db, "certificate.create", object_type="certificate"
    ) as rec:
        rec.details = {"name": body.name, "source": CertSource.SELF_SIGNED.value}
        tenant_id, site_ids = await _new_certificate(db, principal, body, rec)
        vault = _vault(ctx)
        outcome = await _self_signed(
            db, parser, body, rec, tenant_id=tenant_id, own_threshold=body.expiry_notify_days
        )
        cert = await _insert_certificate(db, body, tenant_id, site_ids)
        rec.object_id = cert.id
        version = _self_signed_version(vault, outcome, cert, await svc.new_id(db), 1)
        db.add(version)
        await db.flush()
        await _make_first_current(db, cert, version, rec)
        rec.details["subject"] = version.subject_dn
        _audit_version(rec, version, None)
    return ImportResult(
        certificate=await _certificate_out(db, cert, site_ids, version),
        version=_version_out(version, cert.current_version_id),
        findings=[_finding_out(f) for f in outcome.findings],
    )


@router.post(
    "/{certificate_id}/versions/self-signed",
    response_model=ImportResult,
    status_code=status.HTTP_201_CREATED,
)
async def create_self_signed_version(
    certificate_id: uuid.UUID,
    body: SelfSignedSpec,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    parser: Parser,
) -> ImportResult:
    """A new self-signed version; it becomes current only if the certificate has none."""
    async with Auditor(ctx, principal).action(
        db, "certificate.version_create", object_type="certificate", object_id=certificate_id
    ) as rec:
        rec.details = {"source": CertSource.SELF_SIGNED.value}
        cert, site_ids = await _load_for_change(db, principal, certificate_id, rec)
        vault = _vault(ctx)
        outcome = await _self_signed(
            db,
            parser,
            body,
            rec,
            tenant_id=cert.tenant_id,
            own_threshold=cert.expiry_notify_days,
        )
        version = _self_signed_version(
            vault, outcome, cert, await svc.new_id(db), await svc.next_version_no(db, cert.id)
        )
        db.add(version)
        await db.flush()
        await _make_first_current(db, cert, version, rec)
        await db.refresh(version)
        rec.details["subject"] = version.subject_dn
        _audit_version(rec, version, None)
    return ImportResult(
        certificate=await _certificate_out(db, cert, site_ids, await _current(db, cert)),
        version=_version_out(version, cert.current_version_id),
        findings=[_finding_out(f) for f in outcome.findings],
    )


# --- CSR -------------------------------------------------------------------------------------


@router.post("/csr", response_model=CsrResult, status_code=status.HTTP_201_CREATED)
async def create_csr_certificate(
    body: CsrCertificateCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx, parser: Parser
) -> CsrResult:
    """A new certificate without versions and its pending CSR (M2-Q12a R1)."""
    async with Auditor(ctx, principal).action(
        db, "certificate.create", object_type="certificate"
    ) as rec:
        rec.details = {"name": body.name, "source": CertSource.CSR.value}
        tenant_id, site_ids = await _new_certificate(db, principal, body, rec)
        vault = _vault(ctx)
        request = body.issue_request()
        _audit_spec(rec, request, certificate=False)
        _check(request, certificate=False)
        cert = await _insert_certificate(db, body, tenant_id, site_ids)
        rec.object_id = cert.id
        row = await _new_csr(db, vault, parser, cert, body, principal)
        await db.refresh(cert)
        rec.details.update(csr_id=str(row.id), subject=row.subject_dn)
    return CsrResult(
        certificate=await _certificate_out(db, cert, site_ids, None),
        csr=_csr_out(row),
        pem=csr_svc.pem(row).decode("ascii"),
    )


@router.post(
    "/{certificate_id}/csrs", response_model=CsrResult, status_code=status.HTTP_201_CREATED
)
async def create_csr(
    certificate_id: uuid.UUID,
    body: CsrSpec,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    parser: Parser,
) -> CsrResult:
    """A CSR for an existing certificate (renewal); one pending CSR at a time."""
    async with Auditor(ctx, principal).action(
        db, "certificate.csr_create", object_type="certificate", object_id=certificate_id
    ) as rec:
        cert, site_ids = await _load_for_change(db, principal, certificate_id, rec)
        request = body.issue_request()
        _audit_spec(rec, request, certificate=False)
        vault = _vault(ctx)
        _check(request, certificate=False)
        if await csr_svc.pending(db, cert) is not None:
            raise conflict("csr_pending")
        row = await _new_csr(db, vault, parser, cert, body, principal)
        rec.details.update(csr_id=str(row.id), subject=row.subject_dn)
        current = await _current(db, cert)
    return CsrResult(
        certificate=await _certificate_out(db, cert, site_ids, current),
        csr=_csr_out(row),
        pem=csr_svc.pem(row).decode("ascii"),
    )


@router.get("/{certificate_id}/csrs", response_model=list[CsrOut])
async def list_csrs(certificate_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> list[CsrOut]:
    cert = await _load(db, principal, certificate_id)
    return [_csr_out(row) for row in await csr_svc.of_certificate(db, cert)]


@router.get("/{certificate_id}/csrs/{csr_id}/download")
async def download_csr(
    certificate_id: uuid.UUID,
    csr_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> Response:
    """The CSR in PEM (public data: ``cert.read``, audited like a public download)."""
    async with Auditor(ctx, principal).action(
        db, "certificate.csr_download", object_type="certificate", object_id=certificate_id
    ) as rec:
        rec.details = {"csr_id": str(csr_id)}
        cert = await _load(db, principal, certificate_id)
        rec.tenant_id = cert.tenant_id
        rec.site_ids = await svc.site_ids_of(db, cert.id)
        row = await csr_svc.get(db, cert, csr_id)
        if row is None:
            raise not_found()
        rec.details["status"] = str(row.status)
        file = ExportFile(csr_svc.pem(row), "application/pkcs10", ".csr")
        filename = f"{cert.name}-{row.created_at:%Y%m%d}{file.suffix}"
    return _file_response(file, filename)


@router.post("/{certificate_id}/csrs/{csr_id}/cancel", response_model=CsrOut)
async def cancel_csr(
    certificate_id: uuid.UUID,
    csr_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> CsrOut:
    """Cancel a pending CSR; its key is deleted."""
    async with Auditor(ctx, principal).action(
        db, "certificate.csr_cancel", object_type="certificate", object_id=certificate_id
    ) as rec:
        rec.details = {"csr_id": str(csr_id)}
        cert, _ = await _load_for_change(db, principal, certificate_id, rec)
        row = await csr_svc.get(db, cert, csr_id)
        if row is None:
            raise not_found()
        if row.status is not CsrStatus.PENDING:
            raise conflict("csr_not_pending")
        csr_svc.cancel(row)
        await db.flush()
        await db.refresh(row)
    return _csr_out(row)
