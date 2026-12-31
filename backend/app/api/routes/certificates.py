"""Certificate library API (M2 WP-3): import, versions, current version, metadata, reads.

Decisions (docs/decisions.md, "M2 WP-3"): an import is stored only after the WP-2 assessment
(parsing, policy checks, offline chain building) finished without a rejection (M2-Q25); the
whole upload is one certificate (M2-Q10 (b)); a new certificate needs its private key, a new
version may reuse a previous version's key (M2-Q10 (a)); the user picks the current version
(M2-Q11). Scope rules are in ``app.certs.scope`` (M2-Q02 A). Each action is audited once per
Site of the certificate (Q-33 B). Private key upload depends on the deployment switch
``CRX_CERT_KEY_UPLOAD_ENABLED`` (M2-Q13). Downloads follow "M2 WP-4"; chain completion
("M2 WP-5") asks the worker for AIA downloads and never connects out itself. A new version
uploaded without a key first pairs with the certificate's pending CSR ("M2 WP-6"; self-signed
certificates and CSRs are created in ``app.api.routes.cert_issue``).
"""

import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote

from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.cert_schemas import (
    REASON_MAX,
    AiaAttemptOut,
    CertificateCreate,
    CertificateOut,
    CertificatePage,
    CertificateUpdate,
    ChainCertOut,
    ChainCompletionResult,
    ChainEntryOut,
    CurrentVersionSet,
    DownloadOptions,
    FindingOut,
    ImportOptions,
    ImportResult,
    IssuerCount,
    KeyDownloadRequest,
    StatusCounts,
    VersionCreate,
    VersionOut,
)
from app.api.deps import (
    DB,
    Ctx,
    CurrentPrincipal,
    conflict,
    forbidden,
    key_download_reauth_method,
    not_found,
    unprocessable,
)
from app.audit.auditor import ActionRecord, Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.errors import Finding, IssueCode, Severity
from app.certs.expiry import ExpiryStatus
from app.certs.export import (
    PFX_PASSWORD_MAX,
    PFX_PASSWORD_MIN,
    ExportError,
    ExportFile,
    KeyFormat,
    PfxAlgorithm,
    PublicFormat,
    check_pfx_password,
    public_file,
)
from app.certs.isolation import (
    CertParser,
    ImportOutcome,
    ImportRequest,
    ParseFailed,
    ParserBusy,
    ParseResourceLimit,
)
from app.certs.limits import ImportLimits
from app.certs.parse import fingerprint
from app.certs.scope import can_change, read_filter
from app.checker.certs import allows_client_auth, allows_server_auth
from app.core.context import RequestContext
from app.egress.aia import AiaResult
from app.egress.errors import AIA_WAIT_TIMEOUT, EgressError
from app.models import Certificate, CertSource, CertVersion, CsrRequest, Tenant
from app.services import cert_list, chain_completion
from app.services import certificates as svc
from app.services import csr as csr_svc
from app.services.cert_download import build_key_file
from app.services.system_settings import load_settings
from app.vault import Vault

router = APIRouter(prefix="/api/certificates", tags=["certificates"])
P = Permission

REJECTED = "certificate_rejected"
KEY_UPLOAD_DISABLED = "private_key_upload_disabled"
KEY_DOWNLOAD_DISABLED = "private_key_download_disabled"


def get_cert_parser(request: Request) -> CertParser:
    parser: CertParser = request.app.state.resources.cert_parser
    return parser


Parser = Annotated[CertParser, Depends(get_cert_parser)]


def _vault(ctx: RequestContext) -> Vault:
    if ctx.vault is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable")
    return ctx.vault


def _finding_out(f: Finding) -> FindingOut:
    return FindingOut(
        code=f.code.value, severity=f.severity.value, fingerprint=f.fingerprint, detail=f.detail
    )


def _rejected(findings: tuple[Finding, ...] | list[Finding]) -> HTTPException:
    """422 listing the findings: fixed codes, severities, fingerprints and numbers only."""
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        {"code": REJECTED, "findings": [_finding_out(f).model_dump() for f in findings]},
    )


def _usages(leaf_der: bytes) -> tuple[bool | None, bool | None]:
    """For servers, for clients. None rather than an error: one stored version nobody can read
    must not break the list."""
    try:
        leaf = x509.load_der_x509_certificate(leaf_der)
        return allows_server_auth(leaf), allows_client_auth(leaf)
    except ValueError:
        return None, None


def _version_out(version: CertVersion, current_id: uuid.UUID | None) -> VersionOut:
    server_auth, client_auth = _usages(version.leaf_der)
    return VersionOut(
        id=version.id,
        version_no=version.version_no,
        is_current=version.id == current_id,
        fingerprint_sha256=version.fingerprint_sha256,
        subject_dn=version.subject_dn,
        issuer_dn=version.issuer_dn,
        serial_number=version.serial_number,
        not_before=version.not_before,
        not_after=version.not_after,
        san=version.san,
        chain_length=len(version.chain_der),
        server_auth=server_auth,
        client_auth=client_auth,
        source=str(version.source),
        key_reused=version.key_reused,
        created_at=version.created_at,
    )


def _certificate_item(
    cert: Certificate,
    site_ids: list[uuid.UUID],
    current: CertVersion | None,
    expiry: cert_list.Expiry,
) -> CertificateOut:
    return CertificateOut(
        id=cert.id,
        tenant_id=cert.tenant_id,
        name=cert.name,
        tags=list(cert.tags),
        site_ids=site_ids,
        expiry_notify_days=cert.expiry_notify_days,
        current_version=None if current is None else _version_out(current, cert.current_version_id),
        created_at=cert.created_at,
        updated_at=cert.updated_at,
        days_remaining=expiry.days_remaining,
        expiry_status=expiry.status,
        threshold_days=expiry.threshold_days,
        urgent_days=expiry.urgent_days,
        version_count=expiry.version_count,
        pending_csr=expiry.pending_csr,
    )


async def _certificate_out(
    db: AsyncSession, cert: Certificate, site_ids: list[uuid.UUID], current: CertVersion | None
) -> CertificateOut:
    """A certificate the caller may read, with the list's expiry columns."""
    expiry = await cert_list.expiry_of(db, cert.id)
    return _certificate_item(cert, site_ids, current, expiry)


async def _load(
    db: AsyncSession, principal: Principal, certificate_id: uuid.UUID, *, lock: bool = False
) -> Certificate:
    """404 unless the caller may read the certificate."""
    query = select(Certificate).where(Certificate.id == certificate_id, read_filter(principal))
    if lock:
        # Serialises version numbers and Site changes of one certificate.
        query = query.with_for_update()
    cert = await db.scalar(query)
    if cert is None:
        raise not_found()
    return cert


async def _current(db: AsyncSession, cert: Certificate) -> CertVersion | None:
    if cert.current_version_id is None:
        return None
    return await db.get(CertVersion, cert.current_version_id)


async def _resolve_tenant(
    db: AsyncSession, principal: Principal, requested: uuid.UUID | None
) -> uuid.UUID:
    if requested is None:
        if principal.is_platform_for(P.CERT_WRITE):
            raise unprocessable("tenant_required")
        tenants = principal.tenant_ids_for(P.CERT_WRITE)
        if len(tenants) != 1:
            raise unprocessable("tenant_required") if tenants else forbidden()
        return next(iter(tenants))
    if not principal.can_tenant(P.CERT_READ, requested) or await db.get(Tenant, requested) is None:
        raise not_found()
    return requested


async def _assess(
    db: AsyncSession,
    parser: CertParser,
    body: CertificateCreate | VersionCreate,
    rec: ActionRecord,
    *,
    tenant_id: uuid.UUID,
    own_threshold: int | None,
    require_private_key: bool,
) -> ImportOutcome:
    """Run the WP-2 assessment in the parsing child process; record formats and findings."""
    limits = ImportLimits.from_settings(await load_settings(db))
    request = ImportRequest(
        files=body.file_bytes(),
        password=body.password_text(),
        now=datetime.now(UTC),
        expiring_within_days=await svc.expiry_threshold(db, tenant_id, own_threshold),
        require_private_key=require_private_key,
        limits=limits,
    )
    try:
        outcome = await parser.evaluate(request)
    except ParserBusy:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "import_busy") from None
    except ParseResourceLimit:
        raise _rejected([Finding(IssueCode.PARSE_RESOURCE_LIMIT, Severity.REJECT)]) from None
    except ParseFailed:
        raise _rejected([Finding(IssueCode.UNPARSEABLE, Severity.REJECT)]) from None
    rec.details["formats"] = list(outcome.formats)
    rec.details["findings"] = [f.code.value for f in outcome.findings]
    return outcome


async def _make_first_current(
    db: AsyncSession, cert: Certificate, version: CertVersion, rec: ActionRecord
) -> None:
    """A certificate without a current version (created with a CSR, M2 WP-6) takes its first
    version as current, like an imported certificate (M2-Q11)."""
    made_current = cert.current_version_id is None
    if made_current:
        cert.current_version_id = version.id
        await db.flush()
        await db.refresh(cert)
    rec.details["made_current"] = made_current


def _audit_version(rec: ActionRecord, version: CertVersion, reused_from: int | None) -> None:
    # Not "key_reused": audit details mask every key containing the word "key" (M1d).
    rec.details.update(
        version_no=version.version_no,
        fingerprint=version.fingerprint_sha256,
        reused_from_version=reused_from,
    )


# --- reads -----------------------------------------------------------------------------


def _list_filter(
    tenant_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    tag: Annotated[str | None, Query(max_length=64)] = None,
    expires_before: datetime | None = None,
    expires_after: datetime | None = None,
    # Issuer DN of the current version, or "self_signed".
    issuer: Annotated[str | None, Query(max_length=2000)] = None,
    # SHA-256 fingerprint of an intermediate in the current version's chain.
    intermediate: Annotated[str | None, Query(pattern=r"^[0-9A-Fa-f]{64}$")] = None,
    statuses: Annotated[list[ExpiryStatus] | None, Query(alias="status")] = None,
) -> cert_list.ListFilter:
    """List filters (M2 WP-7a); shared by the list, the status counts and the issuers."""
    return cert_list.ListFilter(
        tenant_id=tenant_id,
        site_id=site_id,
        q=q,
        tag=tag,
        expires_before=expires_before,
        expires_after=expires_after,
        issuer=issuer,
        intermediate=None if intermediate is None else intermediate.lower(),
        statuses=frozenset(statuses or ()),
    )


Filters = Annotated[cert_list.ListFilter, Depends(_list_filter)]


@router.get("", response_model=CertificatePage)
async def list_certificates(
    principal: CurrentPrincipal,
    db: DB,
    filters: Filters,
    sort: cert_list.Sort = cert_list.Sort.DAYS,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CertificatePage:
    rows, total = await cert_list.page(
        db, principal, filters, sort=sort, limit=limit, offset=offset
    )
    sites = await svc.site_ids_by_certificate(db, [cert.id for cert, _, _ in rows])
    return CertificatePage(
        items=[
            _certificate_item(cert, sites[cert.id], current, expiry)
            for cert, current, expiry in rows
        ],
        total=total,
    )


@router.get("/summary", response_model=StatusCounts)
async def status_summary(principal: CurrentPrincipal, db: DB, filters: Filters) -> StatusCounts:
    """Counts for the status buttons above the list; the status filter itself is ignored."""
    counts = await cert_list.status_counts(db, principal, filters)
    return StatusCounts(
        expired=counts[ExpiryStatus.EXPIRED],
        urgent=counts[ExpiryStatus.URGENT],
        soon=counts[ExpiryStatus.SOON],
        valid=counts[ExpiryStatus.VALID],
        no_version=counts[ExpiryStatus.NO_VERSION],
        total=sum(counts.values()),
    )


@router.get("/issuers", response_model=list[IssuerCount])
async def issuers(principal: CurrentPrincipal, db: DB, filters: Filters) -> list[IssuerCount]:
    """Issuers of the current versions with their counts, self-signed as one row (design v5
    A3); the issuer filter itself is ignored."""
    rows = await cert_list.issuer_counts(db, principal, filters)
    return [IssuerCount(issuer_dn=dn, self_signed=dn is None, count=n) for dn, n in rows]


@router.get("/import-options", response_model=ImportOptions)
async def import_options(principal: CurrentPrincipal, db: DB, ctx: Ctx) -> ImportOptions:
    if not principal.tenant_ids_for(P.CERT_WRITE) and not principal.is_platform_for(P.CERT_WRITE):
        raise forbidden()
    limits = ImportLimits.from_settings(await load_settings(db))
    return ImportOptions(
        private_key_upload_enabled=ctx.settings.cert_key_upload_enabled,
        max_bytes=limits.max_bytes,
        max_files=limits.max_files,
        max_certs=limits.max_certs,
        password_max_length=limits.password_max_length,
    )


@router.get("/download-options", response_model=DownloadOptions)
async def download_options(principal: CurrentPrincipal, ctx: Ctx) -> DownloadOptions:
    if not principal.tenant_ids_for(P.CERT_READ) and not principal.is_platform_for(P.CERT_READ):
        raise forbidden()
    return DownloadOptions(
        private_key_download_enabled=ctx.settings.cert_key_download_enabled,
        pfx_password_min_length=PFX_PASSWORD_MIN,
        pfx_password_max_length=PFX_PASSWORD_MAX,
        pfx_algorithms=[a.value for a in PfxAlgorithm],
        reason_max_length=REASON_MAX,
        reauth_max_age_minutes=ctx.settings.reauth_max_age_minutes,
    )


@router.get("/{certificate_id}", response_model=CertificateOut)
async def get_certificate(
    certificate_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> CertificateOut:
    cert = await _load(db, principal, certificate_id)
    return await _certificate_out(
        db, cert, await svc.site_ids_of(db, cert.id), await _current(db, cert)
    )


@router.get("/{certificate_id}/versions", response_model=list[VersionOut])
async def list_versions(
    certificate_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[VersionOut]:
    cert = await _load(db, principal, certificate_id)
    versions = await db.scalars(
        select(CertVersion)
        .where(CertVersion.certificate_id == cert.id)
        .order_by(CertVersion.version_no.desc())
    )
    return [_version_out(v, cert.current_version_id) for v in versions]


def _chain_entry(cert: x509.Certificate, kind: Literal["leaf", "intermediate"]) -> ChainEntryOut:
    return ChainEntryOut(
        kind=kind,
        subject_dn=cert.subject.rfc4514_string(),
        issuer_dn=cert.issuer.rfc4514_string(),
        self_signed=cert.subject == cert.issuer,
        fingerprint_sha256=fingerprint(cert),
        serial_number=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
    )


@router.get("/{certificate_id}/versions/{version_id}/chain", response_model=list[ChainEntryOut])
async def version_chain(
    certificate_id: uuid.UUID, version_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[ChainEntryOut]:
    """The stored leaf and intermediates of a version, leaf first (M2-Q14: a list; the chain
    checks and graph are M3)."""
    cert = await _load(db, principal, certificate_id)
    version = await _version_of(db, cert, version_id)
    leaf = x509.load_der_x509_certificate(version.leaf_der)
    return [
        _chain_entry(leaf, "leaf"),
        *(
            _chain_entry(x509.load_der_x509_certificate(der), "intermediate")
            for der in version.chain_der
        ),
    ]


# --- download (M2 WP-4) ------------------------------------------------------------------
# Decisions (docs/decisions.md, "M2 WP-4"): public formats need cert.read and are audited once
# (design v5 A4); key, bundle and PFX need cert.key_download on every Site of the certificate
# (M2-Q02 A), the deployment switch (M2-Q13c), a recent re-verification (M2-Q03 C, M2-Q20 R1)
# and a reason. The audit row is committed before the file is returned; if it cannot be
# written, no file leaves (M2-Q20). Responses are never cached.

_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _download_name(name: str, version_no: int, suffix: str) -> str:
    return f"{name}-v{version_no}{suffix}"


def _file_response(file: ExportFile, filename: str) -> Response:
    ascii_name = _UNSAFE_NAME.sub("_", filename).strip("._") or "certificate"
    disposition = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"
    return Response(
        content=file.data,
        media_type=file.media_type,
        headers={
            "Content-Disposition": disposition,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def _version_of(db: AsyncSession, cert: Certificate, version_id: uuid.UUID) -> CertVersion:
    version = await db.scalar(
        select(CertVersion).where(
            CertVersion.id == version_id, CertVersion.certificate_id == cert.id
        )
    )
    if version is None:
        raise not_found()
    return version


@router.get("/{certificate_id}/versions/{version_id}/download")
async def download_public(
    certificate_id: uuid.UUID,
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    fmt: Annotated[PublicFormat, Query(alias="format")] = PublicFormat.FULLCHAIN,
) -> Response:
    async with Auditor(ctx, principal).action(
        db, "certificate.download", object_type="certificate", object_id=certificate_id
    ) as rec:
        rec.details = {"format": fmt.value}
        cert = await _load(db, principal, certificate_id)
        rec.tenant_id = cert.tenant_id
        rec.site_ids = await svc.site_ids_of(db, cert.id)
        version = await _version_of(db, cert, version_id)
        rec.details.update(version_no=version.version_no, fingerprint=version.fingerprint_sha256)
        try:
            file = public_file(fmt, version.leaf_der, list(version.chain_der))
        except ExportError as exc:
            raise conflict(exc.code) from None
        filename = _download_name(cert.name, version.version_no, file.suffix)
    return _file_response(file, filename)


@router.post("/{certificate_id}/versions/{version_id}/key-download")
async def download_key(
    certificate_id: uuid.UUID,
    version_id: uuid.UUID,
    body: KeyDownloadRequest,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> Response:
    async with Auditor(ctx, principal).action(
        db, "certificate.key_download", object_type="certificate", object_id=certificate_id
    ) as rec:
        rec.details = {"format": body.format.value}
        cert = await _load(db, principal, certificate_id)
        rec.tenant_id = cert.tenant_id
        site_ids = await svc.site_ids_of(db, cert.id)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_KEY_DOWNLOAD, cert.tenant_id, site_ids):
            raise forbidden()
        version = await _version_of(db, cert, version_id)
        rec.details.update(version_no=version.version_no, fingerprint=version.fingerprint_sha256)
        if not ctx.settings.cert_key_download_enabled:
            raise forbidden(KEY_DOWNLOAD_DISABLED)
        method = key_download_reauth_method(principal, ctx.settings.reauth_max_age_minutes)
        if method is None:
            # Same answer as require_recent_totp(), so the UI handles both alike.
            raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": "reauth_required"})
        rec.details["reauth_method"] = method
        reason = body.reason.strip()
        if not reason:
            raise unprocessable("reason_required")
        if len(reason) > REASON_MAX:
            raise unprocessable("reason_too_long")
        rec.details["justification"] = reason
        password: str | None = None
        if body.format is KeyFormat.PFX:
            rec.details["pfx_algorithm"] = body.pfx_algorithm.value
            if body.pfx_password is None:
                raise unprocessable("pfx_password_required")
            password = body.pfx_password.get_secret_value()
            try:
                check_pfx_password(password)
            except ExportError as exc:
                raise unprocessable(exc.code) from None
        vault = _vault(ctx)
        try:
            file = build_key_file(
                vault,
                cert,
                version,
                body.format,
                pfx_password=password,
                pfx_algorithm=body.pfx_algorithm,
            )
        except ExportError as exc:
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, exc.code) from None
        finally:
            password = None
        filename = _download_name(cert.name, version.version_no, file.suffix)
    # Reached only after the success row is committed (Auditor.action), so every released file
    # has its audit record; a failed commit raises before anything is sent.
    return _file_response(file, filename)


# --- chain completion (M2 WP-5) -----------------------------------------------------------


def _chain_cert_out(cert: x509.Certificate, source: chain_completion.Source) -> ChainCertOut:
    return ChainCertOut(
        subject_dn=cert.subject.rfc4514_string(),
        fingerprint_sha256=fingerprint(cert),
        not_after=cert.not_valid_after_utc,
        source=source.value,
    )


@router.post(
    "/{certificate_id}/versions/{version_id}/complete-chain",
    response_model=ChainCompletionResult,
)
async def complete_chain(
    certificate_id: uuid.UUID,
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> ChainCompletionResult:
    """Complete the stored chain: offline from the tenant's intermediates, then from AIA
    through the worker. Rewrites only the version's chain (decisions.md "M2 WP-5")."""
    async with Auditor(ctx, principal).action(
        db, "certificate.chain_complete", object_type="certificate", object_id=certificate_id
    ) as rec:
        cert = await _load(db, principal, certificate_id)
        rec.tenant_id = cert.tenant_id
        site_ids = await svc.site_ids_of(db, cert.id)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_WRITE, cert.tenant_id, site_ids):
            raise forbidden()
        version = await _version_of(db, cert, version_id)
        rec.details = {"version_no": version.version_no}
        max_certs = ImportLimits.from_settings(await load_settings(db)).max_certs
        expiring = await svc.expiry_threshold(db, cert.tenant_id, cert.expiry_notify_days)
        before_der = list(version.chain_der)
        leaf = x509.load_der_x509_certificate(version.leaf_der)
        stored = chain_completion.load(before_der)
        tenant = chain_completion.load(
            await chain_completion.tenant_intermediates(db, cert.tenant_id)
        )
        # Nothing is locked or open while the worker downloads.
        await db.commit()

        aia_result = AiaResult((), ())
        result = chain_completion.complete(
            leaf,
            stored,
            tenant,
            (),
            max_certs=max_certs,
            now=datetime.now(UTC),
            expiring_within_days=expiring,
        )
        if not result.chain.complete:
            try:
                aia_result = AiaResult.from_payload(await ctx.egress.fetch_aia(version.id))
            except EgressError as exc:
                code = status.HTTP_504_GATEWAY_TIMEOUT
                if exc.code != AIA_WAIT_TIMEOUT:
                    code = status.HTTP_503_SERVICE_UNAVAILABLE
                raise HTTPException(code, exc.code) from None
            result = chain_completion.complete(
                leaf,
                stored,
                tenant,
                aia_result.certificates,
                max_certs=max_certs,
                now=datetime.now(UTC),
                expiring_within_days=expiring,
            )
        after_der = result.chain.chain_der
        rec.details.update(
            before=[fingerprint(c) for c in stored],
            after=[fingerprint(c) for c in result.chain.intermediates],
            root_reached=result.root_reached,
            sources=result.counts(),
            # Not "code": audit details mask every key containing "code" (TOTP, M1d).
            aia_hosts=[{"host": a.host, "result": a.code} for a in aia_result.attempts],
            findings=[f.code.value for f in (*result.findings, *result.rejections)],
            excluded=[f.code.value for f in result.excluded],
        )

        # Check again under lock: the certificate's Sites and the chain may have changed.
        cert = await _load(db, principal, certificate_id, lock=True)
        site_ids = await svc.site_ids_of(db, cert.id)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_WRITE, cert.tenant_id, site_ids):
            raise forbidden()
        locked = await db.scalar(
            select(CertVersion)
            .where(CertVersion.id == version_id, CertVersion.certificate_id == cert.id)
            .with_for_update()
            # The object read before the wait is still in the session: read the row again.
            .execution_options(populate_existing=True)
        )
        if locked is None:
            raise not_found()
        if list(locked.chain_der) != before_der:
            raise conflict("chain_changed")
        if result.rejections:
            raise _rejected(result.rejections)
        changed = after_der != before_der
        rec.details["changed"] = changed
        if changed:
            locked.chain_der = after_der
            await db.flush()
        current_id = cert.current_version_id
    root = result.chain.root
    return ChainCompletionResult(
        changed=changed,
        root_reached=result.root_reached,
        before=[_chain_cert_out(c, chain_completion.Source.STORED) for c in stored],
        after=[_chain_cert_out(c, result.source_of(c)) for c in result.chain.intermediates],
        root=None if root is None else _chain_cert_out(root, result.source_of(root)),
        aia=[AiaAttemptOut(url=a.url, host=a.host, code=a.code) for a in aia_result.attempts],
        findings=[_finding_out(f) for f in result.findings],
        excluded=[_finding_out(f) for f in result.excluded],
        version=_version_out(locked, current_id),
    )


# --- import ----------------------------------------------------------------------------


@router.post("", response_model=ImportResult, status_code=status.HTTP_201_CREATED)
async def create_certificate(
    body: CertificateCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx, parser: Parser
) -> ImportResult:
    async with Auditor(ctx, principal).action(
        db, "certificate.create", object_type="certificate"
    ) as rec:
        rec.details = {"name": body.name}
        tenant_id = await _resolve_tenant(db, principal, body.tenant_id)
        rec.tenant_id = tenant_id
        if not await svc.tenant_has_sites(db, tenant_id, body.site_ids):
            raise unprocessable("unknown_site")
        site_ids = sorted(set(body.site_ids), key=str)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_WRITE, tenant_id, site_ids):
            raise forbidden()
        # A new certificate always comes with its private key (M2-Q10 (a)).
        if not ctx.settings.cert_key_upload_enabled:
            raise forbidden(KEY_UPLOAD_DISABLED)
        if await svc.name_taken(db, tenant_id, body.name):
            raise conflict("certificate_name_taken")
        vault = _vault(ctx)
        outcome = await _assess(
            db,
            parser,
            body,
            rec,
            tenant_id=tenant_id,
            own_threshold=body.expiry_notify_days,
            require_private_key=True,
        )
        # require_private_key=True: an accepted import always carries the key.
        if not outcome.accepted or outcome.private_key_der is None:
            raise _rejected(outcome.findings)

        cert = Certificate(
            tenant_id=tenant_id,
            name=body.name,
            tags=list(dict.fromkeys(body.tags)),
            expiry_notify_days=body.expiry_notify_days,
        )
        db.add(cert)
        await db.flush()
        rec.object_id = cert.id
        await svc.replace_sites(db, cert, site_ids)
        version_id = await svc.new_id(db)
        version = svc.version_from(
            outcome,
            version_id=version_id,
            certificate=cert,
            version_no=1,
            private_key_enc=svc.seal_key(vault, tenant_id, version_id, outcome.private_key_der),
            key_reused=False,
        )
        db.add(version)
        await db.flush()
        # The first version becomes current automatically (M2-Q11).
        cert.current_version_id = version.id
        await db.flush()
        await db.refresh(cert)
        _audit_version(rec, version, None)
    return ImportResult(
        certificate=await _certificate_out(db, cert, site_ids, version),
        version=_version_out(version, cert.current_version_id),
        findings=[_finding_out(f) for f in outcome.findings],
    )


@router.post(
    "/{certificate_id}/versions", response_model=ImportResult, status_code=status.HTTP_201_CREATED
)
async def create_version(
    certificate_id: uuid.UUID,
    body: VersionCreate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    parser: Parser,
) -> ImportResult:
    async with Auditor(ctx, principal).action(
        db, "certificate.version_create", object_type="certificate", object_id=certificate_id
    ) as rec:
        cert = await _load(db, principal, certificate_id, lock=True)
        rec.tenant_id = cert.tenant_id
        site_ids = await svc.site_ids_of(db, cert.id)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_WRITE, cert.tenant_id, site_ids):
            raise forbidden()
        vault = _vault(ctx)
        outcome = await _assess(
            db,
            parser,
            body,
            rec,
            tenant_id=cert.tenant_id,
            own_threshold=cert.expiry_notify_days,
            require_private_key=False,
        )
        if outcome.has_private_key and not ctx.settings.cert_key_upload_enabled:
            raise forbidden(KEY_UPLOAD_DISABLED)
        if not outcome.accepted or outcome.leaf_der is None:
            raise _rejected(outcome.findings)
        leaf = x509.load_der_x509_certificate(outcome.leaf_der)
        if await svc.fingerprint_exists(db, cert.id, fingerprint(leaf)):
            raise conflict("duplicate_version")

        version_id = await svc.new_id(db)
        reused_from: CertVersion | None = None
        paired: CsrRequest | None = None
        if outcome.private_key_der is not None:
            key_enc = svc.seal_key(vault, cert.tenant_id, version_id, outcome.private_key_der)
        # Without a key: the certificate's pending CSR first (M2-Q12a R1), then a previous
        # version's key (M2-Q10 (a)).
        elif (paired := await csr_svc.matching(db, cert, outcome.leaf_der)) is not None:
            key_enc = csr_svc.take_key(vault, paired, version_id)
        else:
            reused_from = await svc.reusable_key_version(db, cert.id, outcome.leaf_der)
            if reused_from is None:
                missing = Finding(IssueCode.PRIVATE_KEY_MISSING, Severity.REJECT, fingerprint(leaf))
                rec.details["findings"].append(missing.code.value)
                raise _rejected([*outcome.findings, missing])
            key_enc = svc.rewrap_key(vault, reused_from, version_id)
        version = svc.version_from(
            outcome,
            version_id=version_id,
            certificate=cert,
            version_no=await svc.next_version_no(db, cert.id),
            private_key_enc=key_enc,
            key_reused=reused_from is not None,
            source=CertSource.UPLOAD if paired is None else CertSource.CSR,
        )
        db.add(version)
        await db.flush()
        if paired is not None:
            csr_svc.complete(paired, version.id)
            rec.details.update(source=CertSource.CSR.value, csr_id=str(paired.id))
        await _make_first_current(db, cert, version, rec)
        await db.refresh(version)
        _audit_version(rec, version, None if reused_from is None else reused_from.version_no)
    # Otherwise a new version does not become current by itself (M2-Q11).
    return ImportResult(
        certificate=await _certificate_out(db, cert, site_ids, await _current(db, cert)),
        version=_version_out(version, cert.current_version_id),
        findings=[_finding_out(f) for f in outcome.findings],
    )


# --- changes ---------------------------------------------------------------------------


@router.put("/{certificate_id}/current-version", response_model=CertificateOut)
async def set_current_version(
    certificate_id: uuid.UUID,
    body: CurrentVersionSet,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> CertificateOut:
    async with Auditor(ctx, principal).action(
        db,
        "certificate.current_version_set",
        object_type="certificate",
        object_id=certificate_id,
    ) as rec:
        cert = await _load(db, principal, certificate_id, lock=True)
        rec.tenant_id = cert.tenant_id
        site_ids = await svc.site_ids_of(db, cert.id)
        rec.site_ids = site_ids
        if not can_change(principal, P.CERT_WRITE, cert.tenant_id, site_ids):
            raise forbidden()
        version = await db.scalar(
            select(CertVersion).where(
                CertVersion.id == body.version_id, CertVersion.certificate_id == cert.id
            )
        )
        if version is None:
            raise not_found()
        previous = await _current(db, cert)
        rec.details = {
            "from_version": None if previous is None else previous.version_no,
            "to_version": version.version_no,
        }
        cert.current_version_id = version.id
        await db.flush()
        await db.refresh(cert)
    return await _certificate_out(db, cert, site_ids, version)


@router.patch("/{certificate_id}", response_model=CertificateOut)
async def update_certificate(
    certificate_id: uuid.UUID,
    body: CertificateUpdate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
) -> CertificateOut:
    async with Auditor(ctx, principal).action(
        db, "certificate.update", object_type="certificate", object_id=certificate_id
    ) as rec:
        cert = await _load(db, principal, certificate_id, lock=True)
        rec.tenant_id = cert.tenant_id
        old_sites = await svc.site_ids_of(db, cert.id)
        rec.site_ids = old_sites
        if not can_change(principal, P.CERT_WRITE, cert.tenant_id, old_sites):
            raise forbidden()
        updates = body.model_dump(exclude_unset=True)
        changes: dict[str, dict[str, Any]] = {}
        new_sites = old_sites
        if updates.get("site_ids") is not None:
            if not await svc.tenant_has_sites(db, cert.tenant_id, updates["site_ids"]):
                raise unprocessable("unknown_site")
            new_sites = sorted(set(updates["site_ids"]), key=str)
            # Both the Sites before and after the change must be the caller's (rule A).
            rec.site_ids = sorted(set(old_sites) | set(new_sites), key=str)
            if not can_change(principal, P.CERT_WRITE, cert.tenant_id, new_sites):
                raise forbidden()
            if new_sites != old_sites:
                changes["site_ids"] = {
                    "old": [str(s) for s in old_sites],
                    "new": [str(s) for s in new_sites],
                }
                await svc.replace_sites(db, cert, new_sites)
        if updates.get("name") is not None and updates["name"] != cert.name:
            if await svc.name_taken(db, cert.tenant_id, updates["name"], exclude=cert.id):
                raise conflict("certificate_name_taken")
            changes["name"] = {"old": cert.name, "new": updates["name"]}
            cert.name = updates["name"]
        if updates.get("tags") is not None:
            tags = list(dict.fromkeys(updates["tags"]))
            if tags != list(cert.tags):
                changes["tags"] = {"old": list(cert.tags), "new": tags}
                cert.tags = tags
        if "expiry_notify_days" in updates and updates["expiry_notify_days"] != (
            cert.expiry_notify_days
        ):
            changes["expiry_notify_days"] = {
                "old": cert.expiry_notify_days,
                "new": updates["expiry_notify_days"],
            }
            cert.expiry_notify_days = updates["expiry_notify_days"]
        rec.details = {"changes": changes}
        await db.flush()
        await db.refresh(cert)
    return await _certificate_out(db, cert, new_sites, await _current(db, cert))
