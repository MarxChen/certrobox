"""One call for the import API (WP-3): parsed material in, leaf, chain and findings out."""

from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from app.certs.chain import Chain, build_chain
from app.certs.errors import Finding, IssueCode, Severity
from app.certs.limits import ImportLimits
from app.certs.parse import ParsedImport
from app.certs.policy import CertRole, check_certificate, check_private_key, select_leaf


@dataclass(frozen=True)
class Assessment:
    leaf: x509.Certificate | None
    chain: Chain | None
    private_key: PrivateKeyTypes | None = field(repr=False)
    findings: tuple[Finding, ...]

    @property
    def accepted(self) -> bool:
        return self.leaf is not None and not any(
            f.severity is Severity.REJECT for f in self.findings
        )


def assess(
    parsed: ParsedImport,
    *,
    now: datetime,
    expiring_within_days: int | None,
    require_private_key: bool,
    limits: ImportLimits,
) -> Assessment:
    """Select the leaf, build the chain and apply the policy checks.

    ``require_private_key`` is True for a new certificate (M2-Q10 (a)); an update without a key
    reuses the previous version's (WP-3). ``expiring_within_days`` is the tenant's expiry
    threshold (Q-27), None to skip that warning.
    """
    findings = list(parsed.findings)
    leaf, leaf_findings = select_leaf(parsed.certificates)
    findings.extend(leaf_findings)
    if leaf is None:
        return Assessment(None, None, parsed.private_key, tuple(findings))

    chain = build_chain(leaf, parsed.certificates, max_certs=limits.max_certs)
    findings.extend(chain.findings)
    checks = [(leaf, CertRole.LEAF)]
    checks += [(c, CertRole.INTERMEDIATE) for c in chain.intermediates]
    if chain.root is not None:
        checks.append((chain.root, CertRole.ROOT))
    for cert, role in checks:
        findings.extend(
            check_certificate(cert, role, now=now, expiring_within_days=expiring_within_days)
        )
    # A link without a verified signature is only acceptable in a rejected import; the policy
    # check rejects the child's signature algorithm, and this keeps that guaranteed.
    rejected = {f.fingerprint for f in findings if f.severity is Severity.REJECT}
    findings.extend(
        Finding(IssueCode.UNSUPPORTED_SIGNATURE_ALGORITHM, Severity.REJECT, fp)
        for fp in chain.unverified
        if fp not in rejected
    )
    findings.extend(check_private_key(leaf, parsed.private_key, require=require_private_key))
    return Assessment(leaf, chain, parsed.private_key, tuple(findings))
