"""Replacement policies ("本次更換政策", M3 WP-5, 02 §5.3): has the certificate been replaced as
the administrator asked? No network, no database: the worker passes the policies in.

Per address, on the expected chain (leaf first):

* a policy **applies** when the leaf's issuer (the chain's second certificate) is one of its
  new or old intermediates (M3-Q20); policies that do not apply are not listed;
* it is **done** when the issuer is a new intermediate, the chain above the leaf equals the
  policy's expected chain (when set), the leaf was issued after the policy's date (when set),
  and the address has no error, i.e. the chain is correct (M3-Q21);
* otherwise it is **not done**, with the reasons.

The result does not change the address's verdict (M3-Q23).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509

from app.certs.parse import fingerprint
from app.checker.report import AddressReport, InspectionReport, PolicyResult

OLD_INTERMEDIATE = "policy_old_intermediate"
CHAIN_MISMATCH = "policy_chain_mismatch"
ISSUED_TOO_EARLY = "policy_issued_too_early"
CHAIN_HAS_ERRORS = "policy_chain_has_errors"


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    new: frozenset[str]
    old: frozenset[str]
    # SHA-256 fingerprints above the leaf, the new intermediate first; None: not checked.
    expected_chain: tuple[str, ...] | None
    issued_after: datetime | None

    @classmethod
    def of(
        cls,
        *,
        id: str,
        name: str,
        new: Sequence[x509.Certificate],
        old: Sequence[x509.Certificate] = (),
        expected_chain: Sequence[x509.Certificate] | None = None,
        issued_after: datetime | None = None,
    ) -> "Policy":
        return cls(
            id=id,
            name=name,
            new=frozenset(fingerprint(c) for c in new),
            old=frozenset(fingerprint(c) for c in old),
            expected_chain=(
                None if expected_chain is None else tuple(fingerprint(c) for c in expected_chain)
            ),
            issued_after=issued_after,
        )


def evaluate_policies(address: AddressReport, policies: Sequence[Policy]) -> list[PolicyResult]:
    chain = [e.sha256 for e in address.expected_chain]
    if len(chain) < 2 or address.expected_chain[0].role != "leaf":
        return []
    issuer = chain[1]
    leaf = next((c for c in address.certificates if c.sha256 == chain[0]), None)
    results: list[PolicyResult] = []
    for policy in policies:
        if issuer not in policy.new and issuer not in policy.old:
            continue
        reasons: list[str] = []
        if issuer not in policy.new:
            reasons.append(OLD_INTERMEDIATE)
        if policy.expected_chain is not None and tuple(chain[1:]) != policy.expected_chain:
            reasons.append(CHAIN_MISMATCH)
        if policy.issued_after is not None and (
            leaf is None or leaf.not_before <= policy.issued_after
        ):
            reasons.append(ISSUED_TOO_EARLY)
        if address.verdict == "error":
            reasons.append(CHAIN_HAS_ERRORS)
        results.append(
            PolicyResult(
                policy_id=policy.id,
                name=policy.name,
                status="not_done" if reasons else "done",
                reasons=reasons,
            )
        )
    return results


def apply_policies(report: InspectionReport, policies: Sequence[Policy]) -> InspectionReport:
    """The report with each address's applicable policies (after revocation, so that a
    revoked certificate is not "done")."""
    if not policies:
        return report
    addresses = [
        a.model_copy(update={"policies": evaluate_policies(a, policies)}) for a in report.addresses
    ]
    return report.model_copy(update={"addresses": addresses})
