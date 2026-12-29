"""Rule engine (M3 WP-3a): offline rules on locally generated PKIs, no network, no database."""

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import verification
from cryptography.x509.oid import NameOID

from app.certs.parse import fingerprint
from app.checker import PLATFORMS, evaluate_certificates, evaluate_probe
from app.checker.certs import leaf_name
from app.checker.hostname import dns_matches, host_matches, named_for
from app.checker.order import analyse_chain
from app.checker.report import InspectionReport
from app.checker.server import guess_server
from app.checker.trust import PlatformStore, evaluate_platform, parse_date
from app.models.enums import TrustPlatform
from app.probe import AddressResult, HttpInfo, ProbeResult
from tests import cert_fixtures as cf
from tests import checker_fixtures as c
from tests.checker_fixtures import CLIENT_AUTH, NOW

HOST = "www.example.com"


def codes(report: InspectionReport) -> set[str]:
    return {f.code for f in report.findings} | {
        f.code for a in report.addresses for f in a.findings
    }


def platform(report: InspectionReport, name: str):  # type: ignore[no-untyped-def]
    return next(p for p in report.addresses[0].platforms if p.platform == name)


def run(
    *sent: x509.Certificate,
    roots: tuple[x509.Certificate, ...] = (),
    host: str = HOST,
    stores: list[PlatformStore] | None = None,
) -> InspectionReport:
    return evaluate_probe(
        c.probe(c.address(*sent), host=host),
        stores=stores if stores is not None else c.stores(*roots),
        now=NOW,
        expiring_within_days=30,
    )


def test_platform_names_match_the_trust_store_enum() -> None:
    assert set(PLATFORMS) == {p.value for p in TrustPlatform}


# --- host names --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "host", "expected"),
    [
        ("www.example.com", "www.example.com", True),
        ("WWW.Example.com", "www.example.com.", True),
        ("*.example.com", "www.example.com", True),
        ("*.example.com", "example.com", False),
        ("*.example.com", "a.b.example.com", False),
        ("f*.example.com", "foo.example.com", False),
        ("*.com", "example.com", False),
        ("www.*.com", "www.example.com", False),
        ("xn--q6v792fv0a.tw", "xn--q6v792fv0a.tw", True),
    ],
)
def test_dns_matches(pattern: str, host: str, expected: bool) -> None:
    assert dns_matches(pattern, host) is expected


def test_ip_target_uses_ip_san_only() -> None:
    p = c.pki(san=("192.0.2.10",), san_ip=("192.0.2.10",))
    assert host_matches(p.leaf.cert, "192.0.2.10") is True
    assert host_matches(p.leaf.cert, "192.0.2.11") is False
    no_san = c.issue("x", issuer=p.inter)
    assert host_matches(no_san.cert, HOST) is None
    # What a device picks by server name (M5 WP-4k): the CN counts too, an IP address never does.
    assert named_for(p.leaf.cert, HOST.upper())
    assert named_for(no_san.cert, "X")
    assert not named_for(no_san.cert, HOST)
    assert not named_for(no_san.cert, "a.x")
    assert not named_for(p.leaf.cert, "192.0.2.10")


def test_ip_target_report() -> None:
    p = c.pki(san=(), san_ip=("192.0.2.10",))
    result = ProbeResult(
        host="192.0.2.10",
        port=443,
        sni=None,
        started_at=NOW,
        finished_at=NOW,
        addresses=[c.address(p.leaf.cert, p.inter.cert)],
    )
    report = evaluate_probe(result, stores=c.stores(p.root.cert), now=NOW, expiring_within_days=30)
    assert report.verdict == "ok", codes(report)


def test_hostname_mismatch_and_cn_is_not_used() -> None:
    p = c.pki(san=("other.example.com",))
    report = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert "hostname_mismatch" in codes(report)
    assert report.verdict == "error"
    # The CN says www.example.com, but without a SAN there is nothing to match (M3-Q11).
    leaf = c.issue(HOST, issuer=p.inter, san=())
    report = run(leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert "no_san" in codes(report)
    assert "hostname_mismatch" not in codes(report)


# --- a good chain and the verdict ----------------------------------------------------------


def test_good_chain_is_green_on_every_platform() -> None:
    p = c.pki()
    report = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert report.verdict == "ok", codes(report)
    address = report.addresses[0]
    assert [e.role for e in address.sent] == ["leaf", "intermediate"]
    assert [(e.role, e.source) for e in address.expected_chain] == [
        ("leaf", "sent"),
        ("intermediate", "sent"),
        ("root", "trust_store"),
    ]
    assert {r.platform: r.result for r in address.platforms} == dict.fromkeys(PLATFORMS, "trusted")
    path = platform(report, "chrome").path
    assert path == [fingerprint(p.leaf.cert), fingerprint(p.inter.cert), fingerprint(p.root.cert)]
    shown = {i.sha256 for i in address.certificates}
    assert fingerprint(p.root.cert) in shown
    assert InspectionReport.from_payload(report.to_payload()) == report


def test_missing_store_is_not_checked_not_failed() -> None:
    p = c.pki()
    report = run(p.leaf.cert, p.inter.cert, stores=[c.store("mozilla", p.root.cert)])
    assert report.verdict == "ok", codes(report)
    assert platform(report, "mozilla").result == "trusted"
    assert platform(report, "apple").result == "not_checked"


# --- sent chain against the expected chain -------------------------------------------------


def test_wrong_order() -> None:
    p = c.pki()
    report = run(p.inter.cert, p.leaf.cert, roots=(p.root.cert,))
    address = report.addresses[0]
    assert [(e.position, e.expected_position, e.role) for e in address.sent] == [
        (1, 2, "intermediate"),
        (2, 1, "leaf"),
    ]
    assert "order_wrong" in codes(report)
    assert report.verdict == "warning"


def test_missing_intermediate() -> None:
    p = c.pki()
    report = run(p.leaf.cert, roots=(p.root.cert,))
    assert "missing_intermediate" in codes(report)
    assert platform(report, "apple").result == "untrusted"
    assert report.verdict == "error"


def test_extra_and_duplicate_certificates() -> None:
    p = c.pki()
    other = c.issue("Unrelated CA", issuer=p.root, ca=True)
    report = run(p.leaf.cert, p.inter.cert, other.cert, p.inter.cert, roots=(p.root.cert,))
    roles = [e.role for e in report.addresses[0].sent]
    assert roles == ["leaf", "intermediate", "extra", "extra"]
    assert "extra_certificate" in codes(report)
    assert report.verdict == "warning"


def test_sent_root_is_information_only() -> None:
    p = c.pki()
    report = run(p.leaf.cert, p.inter.cert, p.root.cert, roots=(p.root.cert,))
    assert report.addresses[0].sent[2].role == "root"
    assert report.addresses[0].expected_chain[2].source == "sent"
    assert "root_sent" in codes(report)
    assert report.verdict == "ok"


def test_wrong_intermediate_signature() -> None:
    p = c.pki()
    # Same name as the real issuer, different key: the leaf's signature does not verify.
    # For example the previous version of the intermediate, still installed on the server.
    impostor = c.issue("Test Issuing CA", issuer=p.root, ca=True, subject=p.inter.cert.subject)
    analysis = analyse_chain([p.leaf.cert, impostor.cert], roots=[p.root.cert])
    found = {f.code for f in analysis.findings}
    assert {"wrong_issuer", "missing_intermediate"} <= found
    assert "extra_certificate" not in found


def test_sent_certificate_whose_signature_fails() -> None:
    # signature_invalid: the names and key identifiers link the leaf to the sent intermediate,
    # but the leaf's signature (one bit flipped) does not verify with the intermediate's key.
    p = c.pki()
    good = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert "signature_invalid" not in codes(good)
    der = bytearray(p.leaf.cert.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 0x01
    tampered = x509.load_der_x509_certificate(bytes(der))
    report = run(tampered, p.inter.cert, roots=(p.root.cert,))
    findings = [f for a in report.addresses for f in a.findings if f.code == "signature_invalid"]
    assert [(f.severity, f.sha256) for f in findings] == [("error", fingerprint(p.inter.cert))]
    assert report.verdict == "error"


def test_small_rsa_key_through_the_rule_engine() -> None:
    # M2's rsa_key_too_small, reported by the inspection as an error (not a rejection).
    p = c.pki()
    for bits, expected in ((1024, True), (2048, False)):
        key = cf.rsa_key(bits)
        leaf = cf.make_cert(
            HOST, key.public_key(), issuer=p.inter.cert, issuer_key=p.inter.key, san=(HOST,)
        )
        report = run(leaf, p.inter.cert, roots=(p.root.cert,))
        assert ("rsa_key_too_small" in codes(report)) is expected, bits
        assert report.verdict == ("error" if expected else "ok"), codes(report)


def test_weak_signature_through_the_rule_engine() -> None:
    # M2's weak_signature_algorithm: a leaf signed with SHA-1 by an RSA intermediate.
    p = c.pki()
    inter_key = cf.rsa_key(2048, 2)
    inter = cf.make_cert(
        "RSA Issuing CA", inter_key.public_key(), issuer=p.root.cert, issuer_key=p.root.key,
        ca=True, san=None,
    )  # fmt: skip
    leaf = cf.make_cert(HOST, cf.ec_key().public_key(), issuer=inter, issuer_key=inter_key)
    report = run(leaf, inter, roots=(p.root.cert,))
    assert report.verdict == "ok", codes(report)
    report = run(cf.weak_signed(leaf, inter_key, "sha1"), inter, roots=(p.root.cert,))
    assert "weak_signature_algorithm" in codes(report)
    assert report.verdict == "error"


def test_cross_certificate_paths_per_platform() -> None:
    old_root = c.issue("Old Root CA", ca=True)
    new_root = c.issue("New Root CA", ca=True)
    # The new root's key and name, signed by the old root (a cross certificate).
    cross = c.issue(
        "New Root CA", issuer=old_root, key=new_root.key, ca=True, subject=new_root.cert.subject
    )
    inter = c.issue("Issuing CA", issuer=new_root, ca=True)
    leaf = c.issue(HOST, issuer=inter, san=(HOST,))
    stores = [
        c.store("chrome", new_root.cert),
        c.store("android", old_root.cert),
        c.store("mozilla", new_root.cert, old_root.cert),
    ]
    report = run(leaf.cert, inter.cert, cross.cert, stores=stores)
    address = report.addresses[0]
    assert [e.role for e in address.sent] == ["leaf", "intermediate", "cross"]
    assert "cross_certificate" in codes(report)
    assert "extra_certificate" not in codes(report)
    # Chrome ends at the new root; Android needs the cross certificate up to the old root.
    assert platform(report, "chrome").path[-1] == fingerprint(new_root.cert)
    assert platform(report, "android").path[-2:] == [
        fingerprint(cross.cert),
        fingerprint(old_root.cert),
    ]
    assert platform(report, "mozilla").path[-1] == fingerprint(new_root.cert)
    assert {platform(report, n).result for n in ("chrome", "android", "mozilla")} == {"trusted"}
    assert report.verdict == "ok", codes(report)


# --- certificate rules ---------------------------------------------------------------------


def test_expired_not_yet_valid_and_expiring() -> None:
    p = c.pki(not_after=NOW - timedelta(days=1))
    report = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert {"expired", "platform_untrusted"} <= codes(report)
    assert platform(report, "chrome").reasons[0].code == "cert_expired"

    p = c.pki(not_before=NOW + timedelta(days=1))
    assert "not_yet_valid" in codes(run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,)))

    p = c.pki(not_after=NOW + timedelta(days=10))
    report = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert "expiring_soon" in codes(report)
    assert report.verdict == "warning"


def test_leaf_without_server_auth() -> None:
    p = c.pki(eku=(CLIENT_AUTH,))
    report = run(p.leaf.cert, p.inter.cert, roots=(p.root.cert,))
    assert "leaf_not_server_auth" in codes(report)
    assert platform(report, "chrome").result == "untrusted"


# --- path validation on each platform -------------------------------------------------------


def _with_inter(**inter_options: object) -> c.Pki:
    root = c.issue("Test Root CA", ca=True)
    inter = c.issue("Test Issuing CA", issuer=root, **{"ca": True, **inter_options})  # type: ignore[arg-type]
    leaf = c.issue(HOST, issuer=inter, san=(HOST,))
    return c.Pki(root, inter, leaf)


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"not_after": NOW - timedelta(days=1)}, "cert_expired"),
        ({"ca": False}, "not_a_ca"),
        ({"key_usage": c.no_cert_sign()}, "key_usage_no_cert_sign"),
        ({"eku": (CLIENT_AUTH,)}, "eku_no_server_auth"),
        (
            {
                "name_constraints": x509.NameConstraints(
                    permitted_subtrees=[x509.DNSName("example.org")], excluded_subtrees=None
                )
            },
            "name_constraints_violated",
        ),
    ],
)
def test_intermediate_problems(options: dict[str, object], reason: str) -> None:
    p = _with_inter(**options)
    result = evaluate_platform(
        c.store("mozilla", p.root.cert), p.leaf.cert, [p.inter.cert], host=HOST, now=NOW
    )
    assert result.result == "untrusted"
    assert reason in {r.code for r in result.reasons}


def test_name_constraints_allow_names_inside() -> None:
    p = _with_inter(
        name_constraints=x509.NameConstraints(
            permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
        )
    )
    result = evaluate_platform(
        c.store("mozilla", p.root.cert), p.leaf.cert, [p.inter.cert], host=HOST, now=NOW
    )
    assert result.result == "trusted"


def test_path_length() -> None:
    root = c.issue("Root", ca=True)
    upper = c.issue("Upper CA", issuer=root, ca=True, path_length=0)
    lower = c.issue("Lower CA", issuer=upper, ca=True)
    leaf = c.issue(HOST, issuer=lower, san=(HOST,))
    result = evaluate_platform(
        c.store("apple", root.cert), leaf.cert, [lower.cert, upper.cert], host=HOST, now=NOW
    )
    assert [r.code for r in result.reasons] == ["path_length_exceeded"]


def test_unknown_and_private_roots() -> None:
    p, other = c.pki(), c.pki()
    result = evaluate_platform(
        c.store("apple", other.root.cert), p.leaf.cert, [p.inter.cert], host=HOST, now=NOW
    )
    assert [r.code for r in result.reasons] == ["no_trusted_root"]
    result = evaluate_platform(
        c.store("apple", other.root.cert),
        p.leaf.cert,
        [p.inter.cert, p.root.cert],
        host=HOST,
        now=NOW,
    )
    assert [r.code for r in result.reasons] == ["untrusted_root"]
    assert result.path == []


# --- platform constraints (M3-Q13) ------------------------------------------------------------


def _constrained(name: str, attrs: dict[str, str], **leaf: object):  # type: ignore[no-untyped-def]
    p = c.pki(**leaf)
    return evaluate_platform(
        c.store(name, p.root.cert, attrs=attrs), p.leaf.cert, [p.inter.cert], host=HOST, now=NOW
    )


def test_mozilla_distrust_after_date() -> None:
    issued = NOW - timedelta(days=30)
    before = (issued - timedelta(days=1)).strftime("%Y.%m.%d")
    on_the_day = issued.strftime("%Y.%m.%d")
    result = _constrained("mozilla", {"Distrust for TLS After Date": before})
    assert [r.code for r in result.reasons] == ["distrusted_after_date"]
    assert _constrained("mozilla", {"Distrust for TLS After Date": on_the_day}).result == "trusted"


def test_chrome_constraints() -> None:
    issued = NOW - timedelta(days=30)
    earlier = str(int((issued - timedelta(seconds=1)).timestamp()))
    assert _constrained("chrome", {"sct_not_after_sec": earlier}).reasons[0].code == (
        "distrusted_after_date"
    )
    later = str(int((issued + timedelta(days=1)).timestamp()))
    assert _constrained("chrome", {"sct_not_after_sec": later}).result == "trusted"
    assert _constrained("chrome", {"permitted_dns_names": "example.com"}).result == "trusted"
    result = _constrained("chrome", {"permitted_dns_names": "example.tw, gov.tw"})
    assert [r.code for r in result.reasons] == ["dns_name_not_permitted"]


def test_microsoft_constraints() -> None:
    issued = NOW - timedelta(days=30)
    past = (NOW - timedelta(days=1)).strftime("%Y %b %d")
    assert _constrained("microsoft", {"Microsoft Disabled Date": past}).reasons[0].code == (
        "root_disabled"
    )
    before = (issued - timedelta(days=2)).strftime("%Y-%m-%d")
    result = _constrained(
        "microsoft",
        {
            "Microsoft Not Before Date": before,
            "Microsoft Not Before EKU List": "Server Authentication;Code Signing",
        },
    )
    assert [r.code for r in result.reasons] == ["distrusted_after_date"]
    other_eku = {
        "Microsoft Not Before Date": before,
        "Microsoft Not Before EKU List": "Code Signing",
    }
    assert _constrained("microsoft", other_eku).result == "trusted"
    disallowed = {"Microsoft Disallow EKU List": "Server Authentication"}
    assert _constrained("microsoft", disallowed).reasons[0].code == "eku_disallowed"
    assert _constrained("microsoft", {"Microsoft TLD Restriction": ".tw"}).reasons[0].code == (
        "tld_not_allowed"
    )
    assert _constrained("microsoft", {"Microsoft TLD Restriction": ".com;.tw"}).result == "trusted"


def test_ccadb_dates_are_applied() -> None:
    issued = NOW - timedelta(days=30)
    mozilla = {"Distrust for TLS After Date": f"{issued.month}/{issued.day - 1}/{issued.year}"}
    assert [r.code for r in _constrained("mozilla", mozilla).reasons] == ["distrusted_after_date"]
    microsoft = {
        "Microsoft Not Before Date": f"{issued.month}/{issued.day - 1}/{issued.year}",
        "Microsoft Not Before EKU List": "Server Authentication",
    }
    assert [r.code for r in _constrained("microsoft", microsoft).reasons] == [
        "distrusted_after_date"
    ]


def test_unreadable_and_free_text_constraints() -> None:
    result = _constrained(
        "mozilla",
        {
            "CA Owner": "Test Owner",
            "Distrust for TLS After Date": "sometime",
            "Mozilla Applied Constraints": "*.gov.tw",
            "Mozilla Status": "Included",
        },
    )
    assert result.result == "trusted"
    assert result.unparsed == ["Distrust for TLS After Date"]
    assert result.constraints == {
        "Distrust for TLS After Date": "sometime",
        "Mozilla Applied Constraints": "*.gov.tw",
    }


@pytest.mark.parametrize(
    "text",
    [
        "4/15/2026",  # CCADB's layout
        "04/15/2026",
        "2026.04.15",
        "2026-04-15",
        "2026/04/15",
        "2026 Apr 15",
        "15 Apr 2026",
        "Apr 15, 2026",
    ],
)
def test_date_formats(text: str) -> None:
    parsed = parse_date(text)
    assert parsed is not None
    assert (parsed.year, parsed.month, parsed.day) == (2026, 4, 15)


# --- comparison with cryptography's verifier (M3-Q12) ---------------------------------------


def _reference(p: c.Pki, *, now=NOW) -> bool:  # type: ignore[no-untyped-def]
    verifier = (
        verification.PolicyBuilder()
        .store(verification.Store([p.root.cert]))
        .time(now)
        .build_server_verifier(x509.DNSName(HOST))
    )
    try:
        verifier.verify(p.leaf.cert, [p.inter.cert])
    except verification.VerificationError:
        return False
    return True


@pytest.mark.parametrize(
    "build",
    [
        lambda: c.pki(),
        lambda: _with_inter(not_after=NOW - timedelta(days=1)),
        lambda: _with_inter(ca=False),
        lambda: _with_inter(key_usage=c.no_cert_sign()),
        lambda: _with_inter(eku=(CLIENT_AUTH,)),
        lambda: _with_inter(
            name_constraints=x509.NameConstraints(
                permitted_subtrees=[x509.DNSName("example.org")], excluded_subtrees=None
            )
        ),
        lambda: c.pki(not_after=NOW - timedelta(days=1)),
        lambda: c.pki(eku=(CLIENT_AUTH,)),
    ],
)
def test_same_result_as_cryptography_verifier(build) -> None:  # type: ignore[no-untyped-def]
    p = build()
    ours = evaluate_platform(
        c.store("mozilla", p.root.cert), p.leaf.cert, [p.inter.cert], host=HOST, now=NOW
    )
    assert (ours.result == "trusted") is _reference(p)


# --- addresses, files, server type -----------------------------------------------------------


def test_addresses_with_different_leaves_and_unreachable_ones() -> None:
    p = c.pki()
    old = c.issue(HOST, issuer=p.inter, san=(HOST,))
    result = c.probe(
        c.address(p.leaf.cert, p.inter.cert, ip="192.0.2.10"),
        c.address(old.cert, p.inter.cert, ip="192.0.2.11"),
        AddressResult(ip="2001:db8::1", result="egress_unreachable"),
    )
    report = evaluate_probe(result, stores=c.stores(p.root.cert), now=NOW, expiring_within_days=30)
    assert "leaf_differs" in codes(report)
    assert [a.verdict for a in report.addresses] == ["ok", "ok", "warning"]
    assert report.verdict == "warning"


def test_failures_without_any_certificate() -> None:
    failed = AddressResult(ip="192.0.2.10", result="probe_handshake_failed", alert="x")
    report = evaluate_probe(c.probe(failed), stores=[], now=NOW, expiring_within_days=30)
    assert {"probe_handshake_failed", "no_address_checked"} <= codes(report)
    assert report.verdict == "error"
    report = evaluate_probe(
        c.probe(error="egress_unreachable"), stores=[], now=NOW, expiring_within_days=30
    )
    assert [f.code for f in report.findings] == ["egress_unreachable"]


def test_file_inspection_with_key_check() -> None:
    p = c.pki()
    report = evaluate_certificates(
        [p.leaf.cert, p.inter.cert],
        stores=c.stores(p.root.cert),
        now=NOW,
        expiring_within_days=30,
        key_matches=False,
    )
    assert report.addresses[0].probe_result == "file"
    assert "private_key_mismatch" in codes(report)
    ok = evaluate_certificates(
        [p.leaf.cert, p.inter.cert],
        stores=c.stores(p.root.cert),
        now=NOW,
        expiring_within_days=30,
        key_matches=True,
    )
    assert ok.verdict == "ok", codes(ok)


@pytest.mark.parametrize(
    ("http", "expected"),
    [
        (HttpInfo(status=302, location="/remote/login?lang=en"), "fortigate_sslvpn"),
        (HttpInfo(status=200, server="xxxxxxxx-xxxxx"), "fortigate"),
        (HttpInfo(status=200, title="GlobalProtect Portal"), "paloalto_globalprotect"),
        (HttpInfo(status=200, server="pve-api-daemon/3.0"), "proxmox_ve"),
        (HttpInfo(status=200, title="ClearPass Policy Manager"), "aruba_clearpass"),
        (HttpInfo(status=200, server="Microsoft-IIS/10.0"), "iis"),
        (HttpInfo(status=200, server="nginx/1.26"), "nginx"),
        (HttpInfo(status=200, server="Apache/2.4.62 (Ubuntu)"), "apache"),
        (HttpInfo(status=200, server="Caddy"), "unknown"),
        (None, "unknown"),
    ],
)
def test_server_guess(http: HttpInfo | None, expected: str) -> None:
    assert guess_server(http).type == expected


def test_report_payload_round_trip_for_probe_with_server() -> None:
    p = c.pki()
    addr = c.address(p.leaf.cert, p.inter.cert, http=HttpInfo(status=200, server="nginx"))
    report = evaluate_probe(
        c.probe(addr), stores=c.stores(p.root.cert), now=NOW, expiring_within_days=None
    )
    assert report.addresses[0].server is not None
    assert report.addresses[0].server.type == "nginx"
    assert InspectionReport.from_payload(report.to_payload()) == report


def test_tls_versions_reach_the_report() -> None:
    p = c.pki()
    protocols = {
        "tls1_0": "unsupported",
        "tls1_1": "unsupported",
        "tls1_2": "supported",
        "tls1_3": "supported",
    }
    failed = AddressResult(
        ip="192.0.2.11",
        result="probe_handshake_failed",
        protocols={"tls1_2": "unknown"},
    )
    report = evaluate_probe(
        c.probe(c.address(p.leaf.cert, p.inter.cert, protocols=protocols), failed),
        stores=c.stores(p.root.cert),
        now=NOW,
        expiring_within_days=30,
    )
    ok, bad = report.addresses
    assert ok.tls_version == "TLSv1.3"
    assert ok.protocols == protocols
    assert bad.tls_version is None
    assert bad.protocols == {"tls1_2": "unknown"}
    # Results stored before the fields existed still load (empty values).
    payload = report.to_payload()
    for a in payload["addresses"]:  # type: ignore[union-attr]
        del a["tls_version"], a["protocols"]  # type: ignore[index]
    old = InspectionReport.from_payload(payload)
    assert old.addresses[0].tls_version is None
    assert old.addresses[0].protocols == {}
    files = evaluate_certificates(
        [p.leaf.cert, p.inter.cert], stores=c.stores(p.root.cert), now=NOW, expiring_within_days=30
    )
    assert files.addresses[0].tls_version is None
    assert files.addresses[0].protocols == {}


def test_leaf_name() -> None:
    p = c.pki("www.example.com")
    stores = c.stores(p.root.cert)

    def files(*certs: x509.Certificate) -> InspectionReport:
        return evaluate_certificates(list(certs), stores=stores, now=NOW, expiring_within_days=30)

    # The leaf's common name, whatever order the file has.
    assert leaf_name(files(p.inter.cert, p.leaf.cert)) == "www.example.com"
    # No common name: the first DNS SAN, else the first IP SAN.
    no_cn = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN")])
    dns = c.issue("x", issuer=p.inter, subject=no_cn, san=("a.example.com", "b.example.com"))
    assert leaf_name(files(dns.cert, p.inter.cert)) == "a.example.com"
    ip = c.issue("x", issuer=p.inter, subject=no_cn, san_ip=("192.0.2.10",))
    assert leaf_name(files(ip.cert, p.inter.cert)) == "192.0.2.10"
    # Online: the first address with a chain; a failed address has none.
    failed = AddressResult(ip="192.0.2.11", result="probe_handshake_failed")
    online = evaluate_probe(
        c.probe(failed, c.address(p.leaf.cert, p.inter.cert)),
        stores=stores,
        now=NOW,
        expiring_within_days=30,
    )
    assert leaf_name(online) == "www.example.com"
    # Nothing to name.
    nothing = evaluate_probe(c.probe(failed), stores=stores, now=NOW, expiring_within_days=30)
    assert leaf_name(nothing) is None
    # A file with a CA certificate only: its chain starts there, so that is the name.
    assert leaf_name(files(p.inter.cert)) == "Test Issuing CA"
