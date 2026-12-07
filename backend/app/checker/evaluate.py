"""The checker's entry points (M3 WP-3): a probe result or a set of certificates in, a report out.

Pure functions: no database, no network (M3-Q01). The caller (the worker, later the crx-agent)
passes the platforms' active trust stores, the time, the expiry warning threshold and, from
WP-3b on, the intermediates completed through AIA.

Address-level results of the probe (02 section 5.2 step 1):

| Probe result                                   | Level   |
| ---------------------------------------------- | ------- |
| probe_handshake_failed, probe_no_certificate   | error   |
| egress_unreachable, egress_timeout,            | warning |
| egress_not_allowed (the address was not        |         |
| checked; for example no IPv6 route)            |         |
| No address could be checked at all             | error   |

Across addresses: the leaves differ (``leaf_differs``, warning: one server behind a load
balancer was not updated). Verdict: any error is red, any warning yellow, else green.
"""

import base64
from collections.abc import Mapping, Sequence
from datetime import datetime

from cryptography import x509

from app.certs.chain import Links
from app.certs.parse import fingerprint
from app.certs.policy import CertRole
from app.checker.certs import cert_info, certificate_findings
from app.checker.hostname import host_matches
from app.checker.order import analyse_chain
from app.checker.report import (
    AddressReport,
    CheckFinding,
    InspectionReport,
    PlatformResult,
    RevocationResult,
    Severity,
    verdict_of,
)
from app.checker.server import guess_server
from app.checker.trust import PLATFORMS, PlatformStore, evaluate_platform
from app.probe import AddressResult, ProbeResult
from app.probe.result import HANDSHAKE_FAILED, NO_CERTIFICATE, OK

HOSTNAME_MISMATCH = "hostname_mismatch"
NO_SAN = "no_san"
PLATFORM_UNTRUSTED = "platform_untrusted"
PRIVATE_KEY_MISMATCH = "private_key_mismatch"
CERTIFICATE_UNPARSEABLE = "certificate_unparseable"
CHAIN_TRUNCATED = "chain_truncated"
NO_ADDRESS_CHECKED = "no_address_checked"
LEAF_DIFFERS = "leaf_differs"
FILE = "file"

_PROBE_ERRORS = frozenset({HANDSHAKE_FAILED, NO_CERTIFICATE})


def _stores(stores: Sequence[PlatformStore]) -> dict[str, PlatformStore]:
    given = {s.platform: s for s in stores}
    return {p: given.get(p, PlatformStore(platform=p, anchors=())) for p in PLATFORMS}


def _evaluate(
    sent: Sequence[x509.Certificate],
    *,
    host: str | None,
    stores: Sequence[PlatformStore],
    now: datetime,
    expiring_within_days: int | None,
    completed: Sequence[x509.Certificate],
) -> tuple[list[CheckFinding], dict[str, x509.Certificate], AddressReport]:
    """Findings, certificates mentioned and a partial report (no ip / probe result yet)."""
    links = Links()
    by_platform = _stores(stores)
    roots = {a.sha256: a.cert for s in by_platform.values() for a in s.anchors}
    analysis = analyse_chain(sent, completed=completed, roots=list(roots.values()), links=links)
    leaf = analysis.leaf
    findings = list(analysis.findings)

    match = host_matches(leaf, host) if host is not None else None
    if host is None or match is None:
        if match is None and _no_san(leaf):
            severity: Severity = "error" if host is not None else "warning"
            findings.append(CheckFinding(code=NO_SAN, severity=severity, sha256=fingerprint(leaf)))
    elif not match:
        findings.append(
            CheckFinding(
                code=HOSTNAME_MISMATCH,
                severity="error",
                sha256=fingerprint(leaf),
                detail={"host": host},
            )
        )

    sent_fps = {fingerprint(c) for c in sent}
    for index, cert in enumerate(analysis.expected):
        if index == 0:
            role = CertRole.LEAF
        elif cert.subject == cert.issuer:
            if fingerprint(cert) not in sent_fps:
                continue  # a platform's root: trusted as it is
            role = CertRole.ROOT
        else:
            role = CertRole.INTERMEDIATE
        findings += certificate_findings(
            cert, role, now=now, expiring_within_days=expiring_within_days
        )

    pool = list({fingerprint(c): c for c in (*sent, *completed)}.values())
    platforms: list[PlatformResult] = [
        evaluate_platform(store, leaf, pool, host=host, now=now, links=links)
        for store in by_platform.values()
    ]
    untrusted = [p.platform for p in platforms if p.result == "untrusted"]
    if untrusted:
        findings.append(
            CheckFinding(code=PLATFORM_UNTRUSTED, severity="error", detail={"platforms": untrusted})
        )

    certs: dict[str, x509.Certificate] = {fingerprint(c): c for c in (*sent, *analysis.expected)}
    for p in platforms:
        for fp in p.path:
            if fp not in certs and fp in roots:
                certs[fp] = roots[fp]
    partial = AddressReport(
        ip=None,
        probe_result=OK,
        verdict="ok",
        certificates=[cert_info(c) for c in certs.values()],
        sent=list(analysis.sent),
        expected_chain=list(analysis.expected_entries),
        platforms=platforms,
    )
    return findings, certs, partial


def _no_san(cert: x509.Certificate) -> bool:
    try:
        cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return True
    return False


def evaluate_address(
    address: AddressResult,
    *,
    host: str | None,
    stores: Sequence[PlatformStore],
    now: datetime,
    expiring_within_days: int | None,
    completed: Sequence[x509.Certificate] = (),
) -> AddressReport:
    if address.result != OK:
        severity: Severity = "error" if address.result in _PROBE_ERRORS else "warning"
        detail: dict[str, str | int | bool | list[str] | None] = (
            {"alert": address.alert} if address.alert else {}
        )
        finding = CheckFinding(code=address.result, severity=severity, detail=detail)
        return AddressReport(
            ip=address.ip,
            probe_result=address.result,
            tls_version=address.tls_version,
            protocols=address.protocols,
            verdict=verdict_of([finding]),
            findings=[finding],
        )
    findings: list[CheckFinding] = []
    sent: list[x509.Certificate] = []
    for item in address.chain:
        try:
            sent.append(x509.load_der_x509_certificate(item.der()))
        except ValueError:
            findings.append(
                CheckFinding(code=CERTIFICATE_UNPARSEABLE, severity="error", sha256=item.sha256)
            )
    if address.chain_truncated:
        findings.append(CheckFinding(code=CHAIN_TRUNCATED, severity="warning"))
    server = guess_server(address.http)
    if not sent:
        findings.append(CheckFinding(code=NO_CERTIFICATE, severity="error"))
        return AddressReport(
            ip=address.ip,
            probe_result=address.result,
            tls_version=address.tls_version,
            protocols=address.protocols,
            verdict=verdict_of(findings),
            server=server,
            findings=findings,
        )
    more, _, partial = _evaluate(
        sent,
        host=host,
        stores=stores,
        now=now,
        expiring_within_days=expiring_within_days,
        completed=completed,
    )
    findings += more
    return partial.model_copy(
        update={
            "ip": address.ip,
            "probe_result": address.result,
            "tls_version": address.tls_version,
            "protocols": address.protocols,
            "verdict": verdict_of(findings),
            "server": server,
            "findings": findings,
        }
    )


def evaluate_probe(
    probe: ProbeResult,
    *,
    stores: Sequence[PlatformStore],
    now: datetime,
    expiring_within_days: int | None,
    completed: Mapping[str, Sequence[x509.Certificate]] | None = None,
) -> InspectionReport:
    """``completed``: intermediates completed through AIA, per address (WP-3b)."""
    completed = completed or {}
    # The name the certificate must match: the SNI, or the address for an IP target.
    host = probe.sni or probe.host
    addresses = [
        evaluate_address(
            a,
            host=host,
            stores=stores,
            now=now,
            expiring_within_days=expiring_within_days,
            completed=completed.get(a.ip, ()),
        )
        for a in probe.addresses
    ]
    findings: list[CheckFinding] = []
    if probe.error is not None:
        findings.append(CheckFinding(code=probe.error, severity="error"))
    elif not any(a.probe_result == OK and a.sent for a in addresses):
        findings.append(CheckFinding(code=NO_ADDRESS_CHECKED, severity="error"))
    leaves = {
        a.ip or "": next((s.sha256 for s in a.sent if s.role == "leaf"), "")
        for a in addresses
        if a.sent
    }
    if len(set(leaves.values())) > 1:
        findings.append(
            CheckFinding(
                code=LEAF_DIFFERS,
                severity="warning",
                detail={"leaves": [f"{ip} {fp}" for ip, fp in sorted(leaves.items())]},
            )
        )
    all_findings = findings + [f for a in addresses for f in a.findings]
    return InspectionReport(
        host=probe.host,
        port=probe.port,
        sni=probe.sni,
        checked_at=now,
        verdict=verdict_of(all_findings),
        addresses=addresses,
        findings=findings,
    )


def evaluate_certificates(
    certificates: Sequence[x509.Certificate],
    *,
    stores: Sequence[PlatformStore],
    now: datetime,
    expiring_within_days: int | None,
    host: str | None = None,
    key_matches: bool | None = None,
    completed: Sequence[x509.Certificate] = (),
) -> InspectionReport:
    """File inspection (02 section 5.1): certificates in the order given.

    ``key_matches``: whether the uploaded private key belongs to the leaf, decided where the
    key was parsed (the api's isolated parser, M2); the key itself never reaches the checker.
    None when no key was given.
    """
    findings: list[CheckFinding] = []
    if not certificates:
        findings.append(CheckFinding(code=NO_CERTIFICATE, severity="error"))
        address = AddressReport(
            ip=None, probe_result=FILE, verdict=verdict_of(findings), findings=findings
        )
    else:
        more, _, partial = _evaluate(
            certificates,
            host=host,
            stores=stores,
            now=now,
            expiring_within_days=expiring_within_days,
            completed=completed,
        )
        findings += more
        if key_matches is False:
            leaf = next(s.sha256 for s in partial.sent if s.role == "leaf")
            findings.append(CheckFinding(code=PRIVATE_KEY_MISMATCH, severity="error", sha256=leaf))
        address = partial.model_copy(
            update={"probe_result": FILE, "verdict": verdict_of(findings), "findings": findings}
        )
    return InspectionReport(
        host=host,
        port=None,
        sni=None,
        checked_at=now,
        verdict=address.verdict,
        addresses=[address],
    )


# --- revocation (WP-3b) ------------------------------------------------------------------------

REVOKED = "revoked"
REVOCATION_UNKNOWN = "revocation_unknown"


def revocation_pairs(
    address: AddressReport,
) -> list[tuple[x509.Certificate, x509.Certificate | None]]:
    """(certificate, issuer) for the leaf and each intermediate of the expected chain; the
    issuer is None when the chain stops there (no root reached)."""
    der = {c.sha256: c.der_b64 for c in address.certificates}
    chain = [
        x509.load_der_x509_certificate(base64.b64decode(der[e.sha256]))
        for e in address.expected_chain
        if e.sha256 in der
    ]
    pairs: list[tuple[x509.Certificate, x509.Certificate | None]] = []
    for index, cert in enumerate(chain):
        if cert.subject == cert.issuer:
            break  # a root (or a self-signed leaf): not checked
        pairs.append((cert, chain[index + 1] if index + 1 < len(chain) else None))
    return pairs


def apply_revocation(
    report: InspectionReport, results: Mapping[str, Sequence[RevocationResult]]
) -> InspectionReport:
    """Add revocation results (per address ip) and their findings, and re-judge the verdict:
    revoked is an error, unknown a warning (M3-Q14)."""
    addresses: list[AddressReport] = []
    for address in report.addresses:
        found = list(results.get(address.ip or "", ()))
        if not found:
            addresses.append(address)
            continue
        findings = list(address.findings)
        for r in found:
            if r.status == "revoked":
                findings.append(
                    CheckFinding(
                        code=REVOKED,
                        severity="error",
                        sha256=r.sha256,
                        detail={
                            "reason": r.reason,
                            "revoked_at": r.revoked_at.isoformat() if r.revoked_at else None,
                        },
                    )
                )
            elif r.status == "unknown":
                findings.append(
                    CheckFinding(
                        code=REVOCATION_UNKNOWN,
                        severity="warning",
                        sha256=r.sha256,
                        detail={"reason": r.reason},
                    )
                )
        addresses.append(
            address.model_copy(
                update={"revocation": found, "findings": findings, "verdict": verdict_of(findings)}
            )
        )
    all_findings = list(report.findings) + [f for a in addresses for f in a.findings]
    return report.model_copy(update={"addresses": addresses, "verdict": verdict_of(all_findings)})
