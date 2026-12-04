"""Chain completion (M2 WP-5): complete a stored version's chain offline, then from AIA.

Candidates (M2-Q06b S1: ordering and signatures only, no trust evaluation):

- ``stored``: the version's current intermediates;
- ``tenant``: intermediates stored with any version of the same tenant (never another tenant).
  They are public certificates; they may come from Sites the caller cannot see (WP-5 plan
  section 11, item 2). Only those whose names connect to the leaf are considered, and those not
  chosen are not reported;
- ``aia``: certificates the worker downloaded (``app.egress.aia``).

``tenant`` and ``aia`` candidates must pass the WP-2 certificate checks (validity, key type and
size, signature algorithm) before they are used; the ones that fail are listed as excluded. The
chain is then built with the M2-Q06c C1 rule (``app.certs.chain``), and the whole new chain is
checked again like an import: a rejection keeps the stored chain.
"""

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from cryptography import x509
from sqlalchemy import LargeBinary, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.certs.chain import Chain, build_chain
from app.certs.errors import Finding, IssueCode, Severity
from app.certs.parse import fingerprint
from app.certs.policy import CertRole, check_certificate
from app.models import CertVersion


class Source(StrEnum):
    STORED = "stored"
    TENANT = "tenant"
    AIA = "aia"


# Codes about certificates that were offered but not chosen: not reported for tenant candidates.
_NOT_CHOSEN = frozenset({IssueCode.UNRELATED_CERTIFICATE, IssueCode.SIGNATURE_MISMATCH})


async def tenant_intermediates(db: AsyncSession, tenant_id: uuid.UUID) -> list[bytes]:
    """Every distinct intermediate (DER) stored with a version of ``tenant_id``."""
    der = func.unnest(CertVersion.chain_der, type_=LargeBinary).label("der")
    rows = await db.scalars(select(der).where(CertVersion.tenant_id == tenant_id).distinct())
    return list(rows)


def load(ders: Iterable[bytes]) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    for der in ders:
        try:
            certs.append(x509.load_der_x509_certificate(der))
        except ValueError:
            continue
    return certs


def _connected(
    leaf: x509.Certificate, pool: Sequence[x509.Certificate], max_certs: int
) -> list[x509.Certificate]:
    """The pool certificates whose Subject DN is an issuer name reachable from the leaf."""
    names = {leaf.issuer}
    chosen: dict[str, x509.Certificate] = {}
    for _ in range(max_certs):
        added = [c for c in pool if c.subject in names and fingerprint(c) not in chosen]
        if not added:
            break
        for c in added:
            chosen[fingerprint(c)] = c
            names.add(c.issuer)
    return list(chosen.values())


def _role(cert: x509.Certificate) -> CertRole:
    return CertRole.ROOT if cert.subject == cert.issuer else CertRole.INTERMEDIATE


@dataclass(frozen=True)
class Completion:
    chain: Chain
    # Warnings and information about the new chain.
    findings: tuple[Finding, ...]
    # Rejections of the new chain as a whole (then the stored chain is kept).
    rejections: tuple[Finding, ...]
    # Tenant / AIA candidates that failed the certificate checks and were not used.
    excluded: tuple[Finding, ...]
    sources: dict[str, Source]

    def source_of(self, cert: x509.Certificate) -> Source:
        return self.sources.get(fingerprint(cert), Source.STORED)

    @property
    def root_reached(self) -> bool:
        return self.chain.root is not None

    def counts(self) -> dict[str, int]:
        used = [*self.chain.intermediates]
        if self.chain.root is not None:
            used.append(self.chain.root)
        return {
            s.value: sum(1 for c in used if self.source_of(c) is s)
            for s in (Source.TENANT, Source.AIA)
        }


def complete(
    leaf: x509.Certificate,
    stored: Sequence[x509.Certificate],
    tenant: Sequence[x509.Certificate],
    aia: Sequence[x509.Certificate],
    *,
    max_certs: int,
    now: datetime,
    expiring_within_days: int | None,
) -> Completion:
    sources: dict[str, Source] = {}
    for source, certs in (
        (Source.AIA, aia),
        (Source.TENANT, _connected(leaf, tenant, max_certs)),
        (Source.STORED, stored),
    ):
        # Later sources win: a certificate already stored stays "stored".
        sources.update((fingerprint(c), source) for c in certs)
    sources.pop(fingerprint(leaf), None)

    pool: dict[str, x509.Certificate] = {}
    excluded: list[Finding] = []
    for cert in [*stored, *tenant, *aia]:
        fp = fingerprint(cert)
        if fp not in sources or fp in pool:
            continue
        if sources[fp] is not Source.STORED:
            problems = [
                f
                for f in check_certificate(cert, _role(cert), now=now, expiring_within_days=None)
                if f.severity is Severity.REJECT
            ]
            if problems:
                excluded.extend(problems)
                continue
        pool[fp] = cert

    chain = build_chain(leaf, [leaf, *pool.values()], max_certs=max_certs)
    findings = [
        f
        for f in chain.findings
        if not (f.code in _NOT_CHOSEN and sources.get(f.fingerprint or "") is Source.TENANT)
    ]
    checks = [(c, CertRole.INTERMEDIATE) for c in chain.intermediates]
    if chain.root is not None:
        checks.append((chain.root, CertRole.ROOT))
    for cert, role in checks:
        findings.extend(
            check_certificate(cert, role, now=now, expiring_within_days=expiring_within_days)
        )
    rejected = {f.fingerprint for f in findings if f.severity is Severity.REJECT}
    findings.extend(
        Finding(IssueCode.UNSUPPORTED_SIGNATURE_ALGORITHM, Severity.REJECT, fp)
        for fp in chain.unverified
        if fp not in rejected
    )
    return Completion(
        chain=chain,
        findings=tuple(f for f in findings if f.severity is not Severity.REJECT),
        rejections=tuple(f for f in findings if f.severity is Severity.REJECT),
        excluded=tuple(excluded),
        sources={fp: s for fp, s in sources.items() if fp in pool},
    )
