"""Offline chain building with per-link signature verification (M2-Q06a B, M2-Q06d).

Uses only the certificates it is given: the import's (WP-3), or the stored chain plus the
tenant's stored intermediates and AIA downloads (WP-5 chain completion). From the leaf up, a
step looks for a not yet used certificate whose Subject DN equals the child's Issuer DN (and
whose SKI equals the child's AKI when both are present); a candidate is linked only if the
child's signature verifies with its key. This establishes ordering and per-link signatures, not
trust: there is no trust store, revocation or policy evaluation (M2-Q06b, M3).

Rules (docs/decisions.md, M2 WP-2 and WP-5):
- A name match whose signature fails is not linked (SIGNATURE_MISMATCH warning).
- A signature that cannot be verified at all (SHA-1 / MD5, unsupported key) is linked only when
  it is the sole candidate, and recorded in ``unverified``: such an import is always rejected.
- A self-signed root's own signature is not evaluated (M2-Q09 section 4).
- Every possible path is listed and one is chosen (M2-Q06c C1): a path that reaches a
  self-signed root first, then the shortest, then the one whose earliest-expiring certificate
  expires latest, then the latest-expiring issuer of the leaf, then by fingerprints (so the
  result never depends on input order). Several verified candidates at a step of the chosen
  path (cross certificates) are all reported.
- Building stops at a self-signed certificate (the root). The root is not part of the stored
  chain (fullchain convention).
- A chain that does not reach a root gets a MISSING_INTERMEDIATE warning (M2-Q09 #5).
- Provided certificates not used by the chain are reported and not stored.
- The chain never holds more certificates than the import limit, so it cannot loop.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from app.certs.errors import Finding, IssueCode, Severity
from app.certs.parse import fingerprint


@dataclass(frozen=True)
class Chain:
    leaf: x509.Certificate
    # Issuer of the leaf first; excludes the leaf and the root.
    intermediates: tuple[x509.Certificate, ...]
    # The self-signed certificate the chain ends at, when provided; not stored.
    root: x509.Certificate | None
    # Ends at a self-signed certificate (the root, or a self-signed leaf).
    complete: bool
    findings: tuple[Finding, ...]
    # Fingerprints of certificates linked to their issuer without a verified signature (the
    # algorithm cannot be verified). The import must be rejected; assess() makes sure it is.
    unverified: tuple[str, ...] = ()

    @property
    def chain_der(self) -> list[bytes]:
        """What cert_version.chain_der stores: the intermediates, leaf's issuer first."""
        return [c.public_bytes(serialization.Encoding.DER) for c in self.intermediates]


class _Links:
    """Issuer checks between provided certificates, each signature verified at most once."""

    def __init__(self) -> None:
        self._results: dict[tuple[str, str], bool | None] = {}

    @staticmethod
    def names_match(child: x509.Certificate, parent: x509.Certificate) -> bool:
        if child.issuer != parent.subject:
            return False
        aki = _authority_key_id(child)
        ski = _subject_key_id(parent)
        return aki is None or ski is None or aki == ski

    def signature(self, child: x509.Certificate, parent: x509.Certificate) -> bool | None:
        """True verified, False wrong signature, None cannot be verified.

        cryptography does not verify SHA-1 / MD5 signatures or keys it does not support; such a
        child is rejected by the policy check anyway (M2-Q09 #9, #11).
        """
        key = (fingerprint(child), fingerprint(parent))
        if key not in self._results:
            result: bool | None
            try:
                child.verify_directly_issued_by(parent)
            except InvalidSignature:
                result = False
            except (ValueError, TypeError, UnsupportedAlgorithm):
                result = None
            else:
                result = True
            self._results[key] = result
        return self._results[key]

    def self_signed(self, cert: x509.Certificate) -> bool:
        # A root's own signature is not evaluated (M2-Q09 section 4: roots are trusted through
        # a trust store), so an old SHA-1 self-signed root still counts as one.
        return self.names_match(cert, cert) and self.signature(cert, cert) is not False


# Shared with the inspection's per-platform path building (app.checker.trust, M3 WP-3).
Links = _Links


@dataclass(frozen=True)
class _Path:
    intermediates: tuple[x509.Certificate, ...]
    root: x509.Certificate | None
    unverified: tuple[str, ...]

    @property
    def certificates(self) -> tuple[x509.Certificate, ...]:
        return self.intermediates + ((self.root,) if self.root is not None else ())

    def rank(self, leaf: x509.Certificate) -> tuple[object, ...]:
        """Larger is better (M2-Q06c C1, then fixed tie-breakers)."""
        certs = self.certificates
        earliest = min((c.not_valid_after_utc for c in certs), default=leaf.not_valid_after_utc)
        issuer = certs[0].not_valid_after_utc if certs else leaf.not_valid_after_utc
        # Last resort, so the choice never depends on the input order.
        prints = tuple(fingerprint(c) for c in certs)
        return (self.root is not None, -len(certs), earliest, issuer, prints)


# Enough for any real hierarchy; bounds the work on a crafted set of mutually signed CAs.
MAX_PATHS = 256


def _paths(
    leaf: x509.Certificate,
    pool: dict[str, x509.Certificate],
    links: _Links,
    max_certs: int,
) -> list[_Path]:
    """Every path from the leaf up through ``pool`` (depth-first, at most MAX_PATHS)."""
    found: list[_Path] = []

    def walk(
        current: x509.Certificate,
        chain: tuple[x509.Certificate, ...],
        used: frozenset[str],
        unverified: tuple[str, ...],
    ) -> None:
        if len(found) >= MAX_PATHS:
            return
        if 1 + len(chain) >= max_certs:
            found.append(_Path(chain, None, unverified))
            return
        named = [c for fp, c in pool.items() if fp not in used and links.names_match(current, c)]
        verified = [c for c in named if links.signature(current, c) is True]
        marks = unverified
        if not verified:
            unverifiable = [c for c in named if links.signature(current, c) is None]
            if len(unverifiable) != 1:
                found.append(_Path(chain, None, unverified))
                return
            # Linked so the result shows the real problem (the child's signature algorithm,
            # rejected by the policy check) rather than a missing issuer.
            verified = unverifiable
            marks = (*unverified, fingerprint(current))
        for parent in sorted(verified, key=fingerprint):
            if links.self_signed(parent):
                found.append(_Path(chain, parent, marks))
            else:
                walk(parent, (*chain, parent), used | {fingerprint(parent)}, marks)

    if links.self_signed(leaf):
        return [_Path((), None, ())]
    walk(leaf, (), frozenset({fingerprint(leaf)}), ())
    return found


def build_chain(
    leaf: x509.Certificate, certificates: Sequence[x509.Certificate], *, max_certs: int
) -> Chain:
    links = _Links()
    pool = {fingerprint(c): c for c in certificates}
    findings: list[Finding] = []

    complete = links.self_signed(leaf)
    best = max(_paths(leaf, pool, links, max_certs), key=lambda p: p.rank(leaf))
    intermediates, root = list(best.intermediates), best.root
    complete = complete or root is not None
    unverified = list(best.unverified)
    used = {fingerprint(leaf)} | {fingerprint(c) for c in best.certificates}

    # Report along the chosen path: other verified candidates (cross certificates) and name
    # matches whose signature failed.
    mismatched: dict[str, x509.Certificate] = {}
    cross: dict[str, x509.Certificate] = {}
    for child in [leaf, *intermediates]:
        named = [c for fp, c in pool.items() if links.names_match(child, c) and c is not child]
        verified = [c for c in named if links.signature(child, c) is True]
        if len(verified) > 1:
            cross.update((fingerprint(c), c) for c in verified)
        for c in named:
            if links.signature(child, c) is False:
                mismatched[fingerprint(c)] = c
    current = intermediates[-1] if intermediates else leaf

    if not complete:
        findings.append(
            Finding(
                IssueCode.MISSING_INTERMEDIATE,
                Severity.WARNING,
                fingerprint(current),
                {"issuer": current.issuer.rfc4514_string()},
            )
        )
    if root is not None:
        findings.append(Finding(IssueCode.ROOT_NOT_STORED, Severity.INFO, fingerprint(root)))
    for fp, cert in cross.items():
        findings.append(
            Finding(
                IssueCode.CROSS_CERTIFICATE,
                Severity.WARNING,
                fp,
                {"subject": cert.subject.rfc4514_string(), "selected": fp in used},
            )
        )
    for fp, cert in pool.items():
        if fp in used or fp in cross:
            continue
        code = IssueCode.SIGNATURE_MISMATCH if fp in mismatched else IssueCode.UNRELATED_CERTIFICATE
        findings.append(
            Finding(code, Severity.WARNING, fp, {"subject": cert.subject.rfc4514_string()})
        )
    return Chain(
        leaf=leaf,
        intermediates=tuple(intermediates),
        root=root,
        complete=complete,
        findings=tuple(findings),
        unverified=tuple(unverified),
    )


def _authority_key_id(cert: x509.Certificate) -> bytes | None:
    try:
        ext = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except x509.ExtensionNotFound:
        return None
    return ext.value.key_identifier


def _subject_key_id(cert: x509.Certificate) -> bytes | None:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except x509.ExtensionNotFound:
        return None
    return ext.value.digest
