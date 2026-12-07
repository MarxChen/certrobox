"""What the server sent against the expected chain (02 section 5.2 step 3, section 5.3).

The expected chain is M2's offline chain building (``app.certs.chain.build_chain``, choice C1:
a path to a self-signed root first, then the shortest...) over what the server sent, the
completed intermediates (WP-3b) and the platforms' roots. Rules:

| Rule                                                  | Code                    | Level   |
| ----------------------------------------------------- | ----------------------- | ------- |
| The chain does not reach a root                       | missing_intermediate    | error   |
| An intermediate of the chain was not sent (AIA, 3b)   | intermediate_not_sent   | error   |
| A sent certificate's signature does not verify        | signature_invalid       | error   |
| A sent CA has the issuer's name but another key (for  | wrong_issuer            | error   |
| example the previous version of the intermediate)     |                         |         |
| The leaf is not first, or the chain is out of order   | order_wrong             | warning |
| A sent certificate is on no path from the leaf        | extra_certificate       | warning |
| The server sends a self-signed root                   | root_sent               | info    |
| The server sends a cross certificate (another issuer  | cross_certificate       | info    |
| path from the leaf, not the expected one)             |                         |         |
"""

import itertools
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography import x509

from app.certs.chain import Links, build_chain
from app.certs.errors import IssueCode
from app.certs.parse import fingerprint
from app.certs.policy import is_ca
from app.checker.certs import is_self_signed
from app.checker.report import ChainEntry, ChainSource, CheckFinding, SentEntry, SentRole

MAX_CHAIN = 10

MISSING_INTERMEDIATE = "missing_intermediate"
INTERMEDIATE_NOT_SENT = "intermediate_not_sent"
SIGNATURE_INVALID = "signature_invalid"
WRONG_ISSUER = "wrong_issuer"
ORDER_WRONG = "order_wrong"
EXTRA_CERTIFICATE = "extra_certificate"
ROOT_SENT = "root_sent"
CROSS_CERTIFICATE = "cross_certificate"


@dataclass(frozen=True)
class ChainAnalysis:
    leaf: x509.Certificate
    # Leaf first; the root last when one was reached.
    expected: tuple[x509.Certificate, ...]
    expected_entries: tuple[ChainEntry, ...]
    sent: tuple[SentEntry, ...]
    findings: tuple[CheckFinding, ...]


def pick_leaf(sent: Sequence[x509.Certificate]) -> x509.Certificate:
    """The first certificate when it is not a CA, else the first one that is not a CA, else the
    first one (a server may send a CA certificate as its own)."""
    if not is_ca(sent[0]):
        return sent[0]
    return next((c for c in sent if not is_ca(c)), sent[0])


def _reachable(
    start: Sequence[x509.Certificate], pool: Sequence[x509.Certificate], links: Links
) -> set[str]:
    """Fingerprints of the pool certificates that issued (by name and verified signature) one
    of ``start`` or, transitively, of each other."""
    found: set[str] = set()
    frontier = list(start)
    while frontier:
        child = frontier.pop()
        for parent in pool:
            fp = fingerprint(parent)
            if fp in found or parent is child or not Links.names_match(child, parent):
                continue
            if links.signature(child, parent) is not False:
                found.add(fp)
                if not is_self_signed(parent):
                    frontier.append(parent)
    return found


def _ordered(sequence: list[int]) -> bool:
    return all(a < b for a, b in itertools.pairwise(sequence))


def analyse_chain(
    sent: Sequence[x509.Certificate],
    *,
    completed: Sequence[x509.Certificate] = (),
    roots: Sequence[x509.Certificate] = (),
    links: Links | None = None,
) -> ChainAnalysis:
    """``sent`` must not be empty."""
    links = links or Links()
    leaf = pick_leaf(sent)
    sent_fps = [fingerprint(c) for c in sent]
    completed_fps = {fingerprint(c) for c in completed}
    # Only roots that may issue something here: keeps the pool (and the work) small.
    issuers = {c.issuer.public_bytes() for c in (*sent, *completed)}
    candidates: dict[str, x509.Certificate] = {}
    for cert in (*sent, *completed, *roots):
        if cert in sent or cert in completed or cert.subject.public_bytes() in issuers:
            candidates.setdefault(fingerprint(cert), cert)
    chain = build_chain(leaf, list(candidates.values()), max_certs=MAX_CHAIN)

    expected: list[x509.Certificate] = [leaf, *chain.intermediates]
    if chain.root is not None:
        expected.append(chain.root)
    findings: list[CheckFinding] = []

    def source(cert: x509.Certificate) -> ChainSource:
        fp = fingerprint(cert)
        if fp in sent_fps:
            return "sent"
        return "aia" if fp in completed_fps else "trust_store"

    entries = [ChainEntry(sha256=fingerprint(leaf), role="leaf", source="sent")]
    for cert in chain.intermediates:
        entries.append(
            ChainEntry(sha256=fingerprint(cert), role="intermediate", source=source(cert))
        )
        if source(cert) != "sent":
            findings.append(
                CheckFinding(code=INTERMEDIATE_NOT_SENT, severity="error", sha256=fingerprint(cert))
            )
    if chain.root is not None:
        entries.append(
            ChainEntry(sha256=fingerprint(chain.root), role="root", source=source(chain.root))
        )
    if not chain.complete:
        top = expected[-1]
        findings.append(
            CheckFinding(
                code=MISSING_INTERMEDIATE,
                severity="error",
                sha256=fingerprint(top),
                detail={"issuer": top.issuer.rfc4514_string()},
            )
        )
    for f in chain.findings:
        if f.code is IssueCode.SIGNATURE_MISMATCH and f.fingerprint in sent_fps:
            findings.append(
                CheckFinding(code=SIGNATURE_INVALID, severity="error", sha256=f.fingerprint)
            )

    positions = {fingerprint(c): i for i, c in enumerate(expected, 1)}
    # Issuer names the chain still needs (or uses): a sent CA by that name that is not on the
    # chain is the wrong certificate, not just an extra one.
    wanted_issuers = [c.issuer for c in expected if not is_self_signed(c)]
    on_paths = _reachable(expected[:-1] if chain.root is not None else expected, sent, links)
    entries_sent: list[SentEntry] = []
    for position, (cert, fp) in enumerate(zip(sent, sent_fps, strict=True), 1):
        role: SentRole
        if sent_fps.index(fp) + 1 != position:
            role = "extra"  # the same certificate sent again
        elif fp == fingerprint(leaf):
            role = "leaf"
        elif fp in positions and is_self_signed(cert):
            role = "root"
        elif fp in positions:
            role = "intermediate"
        elif fp in on_paths:
            role = "root" if is_self_signed(cert) else "cross"
        else:
            role = "extra"
        expected_position = positions.get(fp) if role != "extra" else None
        entries_sent.append(
            SentEntry(position=position, expected_position=expected_position, sha256=fp, role=role)
        )
        if role == "root":
            findings.append(CheckFinding(code=ROOT_SENT, severity="info", sha256=fp))
        elif role == "cross":
            findings.append(CheckFinding(code=CROSS_CERTIFICATE, severity="info", sha256=fp))
        elif (
            role == "extra"
            and fp not in positions
            and is_ca(cert)
            and cert.subject in wanted_issuers
        ):
            findings.append(CheckFinding(code=WRONG_ISSUER, severity="error", sha256=fp))
        elif role == "extra":
            findings.append(CheckFinding(code=EXTRA_CERTIFICATE, severity="warning", sha256=fp))

    on_chain = [e.expected_position for e in entries_sent if e.expected_position is not None]
    if sent_fps[0] != fingerprint(leaf) or not _ordered(on_chain):
        findings.append(
            CheckFinding(
                code=ORDER_WRONG,
                severity="warning",
                detail={
                    "sent": [str(p) for p in on_chain],
                },
            )
        )
    return ChainAnalysis(
        leaf=leaf,
        expected=tuple(expected),
        expected_entries=tuple(entries),
        sent=tuple(entries_sent),
        findings=tuple(findings),
    )
