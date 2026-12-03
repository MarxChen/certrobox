"""Import policy checks: reject or warn, per certificate role (M2-Q09, M2-Q10 (a))."""

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from app.certs.errors import Finding, IssueCode, Severity
from app.certs.parse import fingerprint
from app.certs.policy import CertRole, check_certificate, check_private_key, select_leaf
from tests import cert_fixtures as cf

NOW = cf.NOW


def _codes(findings: list[Finding]) -> list[tuple[IssueCode, Severity]]:
    return [(f.code, f.severity) for f in findings]


def _check(
    cert: x509.Certificate, role: CertRole = CertRole.LEAF, days: int | None = 30
) -> list[tuple[IssueCode, Severity]]:
    return _codes(check_certificate(cert, role, now=NOW, expiring_within_days=days))


def _rsa_chain(hash_name: str | None = None) -> tuple[x509.Certificate, x509.Certificate]:
    """(self-signed RSA root, RSA leaf it issued), optionally re-signed with a weak hash."""
    root_key, leaf_key = cf.rsa_key(), cf.rsa_key(2048, 1)
    root = cf.make_cert("RSA Root", root_key.public_key(), issuer_key=root_key, ca=True, san=None)
    leaf = cf.make_cert("leaf", leaf_key.public_key(), issuer=root, issuer_key=root_key)
    if hash_name:
        root = cf.weak_signed(root, root_key, hash_name)
        leaf = cf.weak_signed(leaf, root_key, hash_name)
    return root, leaf


# --- leaf selection (M2-Q09 #2) -----------------------------------------------------------


def test_leaf_is_the_one_non_ca_certificate() -> None:
    h = cf.hierarchy()
    assert select_leaf([h.root, h.leaf, h.inter]) == (h.leaf, [])


def test_no_leaf_is_rejected() -> None:
    h = cf.hierarchy()
    leaf, findings = select_leaf([h.root, h.inter])
    assert leaf is None
    assert _codes(findings) == [(IssueCode.NO_LEAF_CERTIFICATE, Severity.REJECT)]


def test_two_leaves_are_rejected() -> None:
    h, other = cf.hierarchy(), cf.hierarchy()
    leaf, findings = select_leaf([h.leaf, other.leaf, h.inter])
    assert leaf is None
    assert _codes(findings) == [(IssueCode.MULTIPLE_LEAF_CERTIFICATES, Severity.REJECT)] * 2
    assert {f.fingerprint for f in findings} == {fingerprint(h.leaf), fingerprint(other.leaf)}


def test_v1_ca_without_basic_constraints_is_not_a_leaf() -> None:
    ca_key, leaf_key = cf.ec_key(), cf.ec_key()
    ca = cf.make_cert(
        "Old CA", ca_key.public_key(), issuer_key=ca_key, san=None, basic_constraints=False
    )
    leaf = cf.make_cert("leaf", leaf_key.public_key(), issuer=ca, issuer_key=ca_key)
    assert select_leaf([ca, leaf]) == (leaf, [])


# --- validity (M2-Q09 #6-#8, section 4) ---------------------------------------------------


def test_valid_leaf_has_no_findings() -> None:
    assert _check(cf.hierarchy().leaf) == []


@pytest.mark.parametrize(
    ("role", "severity"),
    [
        (CertRole.LEAF, Severity.REJECT),
        (CertRole.INTERMEDIATE, Severity.REJECT),
        (CertRole.ROOT, Severity.WARNING),
    ],
)
def test_expired(role: CertRole, severity: Severity) -> None:
    leaf = cf.hierarchy(not_after=NOW - timedelta(seconds=1)).leaf
    assert _check(leaf, role) == [(IssueCode.EXPIRED, severity)]


def test_not_yet_valid_is_a_warning() -> None:
    leaf = cf.hierarchy(not_before=NOW + timedelta(days=1)).leaf
    assert _check(leaf) == [(IssueCode.NOT_YET_VALID, Severity.WARNING)]


def test_expiring_soon_uses_the_given_threshold() -> None:
    leaf = cf.hierarchy(not_after=NOW + timedelta(days=10)).leaf
    assert _check(leaf, days=10) == [(IssueCode.EXPIRING_SOON, Severity.WARNING)]
    assert _check(leaf, days=9) == []
    assert _check(leaf, days=None) == []


def test_leaf_without_san_is_a_warning() -> None:
    leaf = cf.hierarchy(san=None).leaf
    assert _check(leaf) == [(IssueCode.LEAF_WITHOUT_SAN, Severity.WARNING)]
    assert _check(leaf, CertRole.INTERMEDIATE) == []


# --- keys (M2-Q09 #10, #11, section 5) ----------------------------------------------------


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()])
def test_supported_curves(curve: ec.EllipticCurve) -> None:
    key = cf.ec_key(curve)
    cert = cf.make_cert("leaf", key.public_key(), issuer_key=key)
    assert _check(cert, CertRole.INTERMEDIATE) == []


@pytest.mark.parametrize("role", list(CertRole))
def test_small_rsa_key_is_rejected_for_every_role(role: CertRole) -> None:
    key = cf.rsa_key(1024)
    cert = cf.make_cert("small", key.public_key(), issuer_key=key)
    (finding,) = check_certificate(cert, role, now=NOW, expiring_within_days=None)
    assert (finding.code, finding.severity) == (IssueCode.RSA_KEY_TOO_SMALL, Severity.REJECT)
    assert finding.detail == {"bits": 1024, "minimum": 2048}


def test_rsa_2048_is_accepted() -> None:
    key = cf.rsa_key()
    cert = cf.make_cert("ok", key.public_key(), issuer_key=key)
    assert _check(cert) == []


def test_unsupported_curve_is_rejected() -> None:
    key = cf.ec_key(ec.SECP256K1())
    cert = cf.make_cert("k1", key.public_key(), issuer_key=key)
    (finding,) = check_certificate(cert, CertRole.LEAF, now=NOW, expiring_within_days=None)
    assert finding.code is IssueCode.UNSUPPORTED_KEY_TYPE
    assert finding.detail == {"key_type": "secp256k1"}


def test_ed25519_is_rejected() -> None:
    key = cf.ed25519_key()
    cert = cf.make_cert("ed", key.public_key(), issuer_key=key)
    assert _check(cert, CertRole.ROOT) == [(IssueCode.UNSUPPORTED_KEY_TYPE, Severity.REJECT)]


# --- signature algorithm (M2-Q09 #9, section 4) -------------------------------------------


@pytest.mark.parametrize("hash_name", ["sha1", "md5"])
def test_weak_signature_is_rejected_except_for_the_root(hash_name: str) -> None:
    root, leaf = _rsa_chain(hash_name)
    (finding,) = check_certificate(leaf, CertRole.LEAF, now=NOW, expiring_within_days=None)
    assert (finding.code, finding.severity) == (IssueCode.WEAK_SIGNATURE_ALGORITHM, Severity.REJECT)
    assert finding.detail == {"hash": hash_name}
    assert _check(leaf, CertRole.INTERMEDIATE) == [
        (IssueCode.WEAK_SIGNATURE_ALGORITHM, Severity.REJECT)
    ]
    assert _check(root, CertRole.ROOT) == []


# --- private key (M2-Q09 #4, M2-Q10 (a)) --------------------------------------------------


def test_matching_private_key() -> None:
    h = cf.hierarchy()
    assert check_private_key(h.leaf, h.leaf_key, require=True) == []


def test_mismatched_private_key_is_rejected() -> None:
    h = cf.hierarchy()
    findings = check_private_key(h.leaf, h.inter_key, require=True)
    assert _codes(findings) == [(IssueCode.PRIVATE_KEY_MISMATCH, Severity.REJECT)]
    assert findings[0].fingerprint == fingerprint(h.leaf)


def test_missing_private_key() -> None:
    leaf = cf.hierarchy().leaf
    assert _codes(check_private_key(leaf, None, require=True)) == [
        (IssueCode.PRIVATE_KEY_MISSING, Severity.REJECT)
    ]
    # An update may reuse the previous version's key (WP-3).
    assert check_private_key(leaf, None, require=False) == []


def test_unsupported_private_key_is_rejected() -> None:
    key = cf.ed25519_key()
    cert = cf.make_cert("ed", key.public_key(), issuer_key=key)
    assert _codes(check_private_key(cert, key, require=True)) == [
        (IssueCode.UNSUPPORTED_KEY_TYPE, Severity.REJECT)
    ]
