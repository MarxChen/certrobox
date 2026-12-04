"""Offline chain building with per-link signatures (M2-Q06a B, M2-Q06d) and the combined assessment.

Acceptance is ordering, labels and per-link signatures; never "the chain is trusted".
"""

import dataclasses
from datetime import timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.certs import assess as assess_module
from app.certs.assess import assess
from app.certs.chain import Chain, build_chain
from app.certs.errors import IssueCode, Severity
from app.certs.limits import ImportLimits
from app.certs.parse import fingerprint, parse_import
from tests import cert_fixtures as cf

NOW = cf.NOW


def _build(leaf: x509.Certificate, *certs: x509.Certificate, max_certs: int = 16) -> Chain:
    return build_chain(leaf, [leaf, *certs], max_certs=max_certs)


def _findings(chain: Chain) -> list[tuple[IssueCode, Severity, str | None]]:
    return [(f.code, f.severity, f.fingerprint) for f in chain.findings]


def test_shuffled_input_is_ordered_and_root_is_not_stored() -> None:
    h = cf.hierarchy()
    chain = build_chain(h.leaf, [h.root, h.leaf, h.inter], max_certs=16)
    assert chain.intermediates == (h.inter,)
    assert chain.root == h.root
    assert chain.complete
    assert chain.chain_der == [cf.der(h.inter)]
    assert _findings(chain) == [(IssueCode.ROOT_NOT_STORED, Severity.INFO, fingerprint(h.root))]


def test_longer_chain() -> None:
    h = cf.hierarchy()
    sub_key = cf.ec_key()
    sub = cf.make_cert(
        "Sub CA", sub_key.public_key(), issuer=h.inter, issuer_key=h.inter_key, ca=True, san=None
    )
    leaf_key = cf.ec_key()
    leaf = cf.make_cert("leaf", leaf_key.public_key(), issuer=sub, issuer_key=sub_key)
    chain = _build(leaf, h.root, h.inter, sub)
    assert chain.intermediates == (sub, h.inter)
    assert chain.root == h.root


def test_self_signed_leaf_is_complete() -> None:
    key = cf.ec_key()
    leaf = cf.make_cert("device", key.public_key(), issuer_key=key)
    chain = _build(leaf)
    assert (chain.intermediates, chain.root, chain.complete, chain.findings) == ((), None, True, ())


def test_missing_intermediate_is_a_warning() -> None:
    h = cf.hierarchy()
    chain = _build(h.leaf, h.root)
    assert chain.intermediates == ()
    assert not chain.complete
    assert _findings(chain) == [
        (IssueCode.MISSING_INTERMEDIATE, Severity.WARNING, fingerprint(h.leaf)),
        (IssueCode.UNRELATED_CERTIFICATE, Severity.WARNING, fingerprint(h.root)),
    ]
    assert chain.findings[0].detail == {"issuer": "CN=Test Issuing CA"}


def test_chain_without_root_is_incomplete() -> None:
    """Not reaching a root is reported as a possibly missing intermediate (M2-Q09 #5)."""
    h = cf.hierarchy()
    chain = _build(h.leaf, h.inter)
    assert chain.intermediates == (h.inter,)
    assert chain.root is None
    assert _findings(chain) == [
        (IssueCode.MISSING_INTERMEDIATE, Severity.WARNING, fingerprint(h.inter))
    ]


def test_renewed_sub_ca_with_the_same_name_links_only_the_real_issuer() -> None:
    """New and old SubCA share a DN; only the one whose key signed the leaf is linked."""
    h = cf.hierarchy()
    new_key = cf.ec_key()
    new_inter = cf.make_cert(
        "Test Issuing CA",
        new_key.public_key(),
        issuer=h.root,
        issuer_key=h.root_key,
        ca=True,
        san=None,
    )
    # Without key identifiers only the signature can tell them apart.
    leaf_key = cf.ec_key()
    leaf = cf.make_cert(
        "www.example.com",
        leaf_key.public_key(),
        issuer=new_inter,
        issuer_key=new_key,
        key_ids=False,
    )
    chain = _build(leaf, h.inter, new_inter, h.root)
    assert chain.intermediates == (new_inter,)
    assert chain.root == h.root
    assert (IssueCode.SIGNATURE_MISMATCH, Severity.WARNING, fingerprint(h.inter)) in _findings(
        chain
    )

    # With key identifiers the old SubCA is not even a candidate.
    leaf = cf.make_cert(
        "www.example.com", leaf_key.public_key(), issuer=new_inter, issuer_key=new_key
    )
    chain = _build(leaf, h.inter, new_inter, h.root)
    assert chain.intermediates == (new_inter,)
    assert (IssueCode.UNRELATED_CERTIFICATE, Severity.WARNING, fingerprint(h.inter)) in _findings(
        chain
    )


def test_forged_intermediate_with_copied_name_and_key_id_is_not_linked() -> None:
    h = cf.hierarchy()
    forger_key = cf.ec_key()
    real_ski = h.inter.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    forged = (
        x509.CertificateBuilder()
        .subject_name(h.inter.subject)
        .issuer_name(h.root.subject)
        .public_key(forger_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(real_ski, False)
        .sign(forger_key, hashes.SHA256())
    )
    chain = _build(h.leaf, forged, h.root)
    assert chain.intermediates == ()
    assert not chain.complete
    assert _findings(chain) == [
        (IssueCode.MISSING_INTERMEDIATE, Severity.WARNING, fingerprint(h.leaf)),
        (IssueCode.SIGNATURE_MISMATCH, Severity.WARNING, fingerprint(forged)),
        (IssueCode.UNRELATED_CERTIFICATE, Severity.WARNING, fingerprint(h.root)),
    ]


def _cross_signed() -> tuple[cf.Hierarchy, x509.Certificate, x509.Certificate, object]:
    """The intermediate's key, also certified by a second root (a cross certificate)."""
    h = cf.hierarchy()
    other_root_key = cf.ec_key()
    other_root = cf.make_cert(
        "Other Root CA", other_root_key.public_key(), issuer_key=other_root_key, ca=True, san=None
    )
    cross = cf.make_cert(
        "Test Issuing CA",
        h.inter_key.public_key(),
        issuer=other_root,
        issuer_key=other_root_key,
        ca=True,
        san=None,
        not_after=NOW + timedelta(days=3650),
    )
    return h, other_root, cross, other_root_key


def test_cross_certificates_are_labelled_and_the_extendable_one_is_chosen() -> None:
    h, _, cross, _ = _cross_signed()
    # Only the first root is provided: the original intermediate can be extended to it.
    chain = _build(h.leaf, cross, h.inter, h.root)
    assert chain.intermediates == (h.inter,)
    assert chain.root == h.root
    labels = {
        f.fingerprint: f.detail for f in chain.findings if f.code is IssueCode.CROSS_CERTIFICATE
    }
    assert labels == {
        fingerprint(h.inter): {"subject": "CN=Test Issuing CA", "selected": True},
        fingerprint(cross): {"subject": "CN=Test Issuing CA", "selected": False},
    }
    assert all(f.severity is Severity.WARNING for f in chain.findings if f.fingerprint in labels)


def test_cross_certificate_tie_goes_to_the_latest_expiry() -> None:
    h, other_root, cross, _ = _cross_signed()
    chain = _build(h.leaf, h.inter, cross, h.root, other_root)
    # Both reach a root with the same length and the same earliest expiry (the roots); the
    # leaf's issuer decides: the cross certificate expires later.
    assert chain.intermediates == (cross,)
    assert chain.root == other_root
    assert (IssueCode.UNRELATED_CERTIFICATE, Severity.WARNING, fingerprint(h.root)) in _findings(
        chain
    )


def test_c1_prefers_a_path_to_a_root_over_a_longer_or_later_one() -> None:
    """M2-Q06c C1: reaching a root beats everything, then the shorter path wins."""
    h, other_root, cross, other_root_key = _cross_signed()
    # A second level above the other root: other root -> cross-signed by a third root.
    third_key = cf.ec_key()
    third_root = cf.make_cert(
        "Third Root CA", third_key.public_key(), issuer_key=third_key, ca=True, san=None
    )
    other_by_third = cf.make_cert(
        "Other Root CA",
        other_root_key.public_key(),  # type: ignore[attr-defined]
        issuer=third_root,
        issuer_key=third_key,
        ca=True,
        san=None,
        not_after=NOW + timedelta(days=5000),
    )
    # Without the first root, the original intermediate cannot reach a root: cross wins.
    chain = _build(h.leaf, h.inter, cross, other_root)
    assert chain.intermediates == (cross,)
    assert chain.complete
    # Both paths reach a root; leaf -> inter -> root is shorter than
    # leaf -> cross -> other_by_third -> third_root.
    chain = _build(h.leaf, h.inter, h.root, cross, other_by_third, third_root)
    assert chain.intermediates == (h.inter,)
    assert chain.root == h.root


def test_choice_does_not_depend_on_input_order() -> None:
    h, other_root, cross, _ = _cross_signed()
    certs = [h.inter, cross, h.root, other_root]
    first = _build(h.leaf, *certs)
    second = _build(h.leaf, *reversed(certs))
    assert first.intermediates == second.intermediates
    assert first.root == second.root


def test_earliest_expiry_decides_between_equal_paths() -> None:
    """Same length, both reach a root: the path whose weakest link lasts longer wins."""
    h = cf.hierarchy()
    short_root_key = cf.ec_key()
    short_root = cf.make_cert(
        "Short Root CA",
        short_root_key.public_key(),
        issuer_key=short_root_key,
        ca=True,
        san=None,
        not_after=NOW + timedelta(days=30),
    )
    via_short = cf.make_cert(
        "Test Issuing CA",
        h.inter_key.public_key(),
        issuer=short_root,
        issuer_key=short_root_key,
        ca=True,
        san=None,
        not_after=NOW + timedelta(days=3650),
    )
    chain = _build(h.leaf, h.inter, via_short, h.root, short_root)
    assert chain.intermediates == (h.inter,)
    assert chain.root == h.root


def test_unrelated_certificate_is_reported() -> None:
    h, other = cf.hierarchy(), cf.hierarchy()
    chain = _build(h.leaf, h.inter, h.root, other.inter)
    assert (
        IssueCode.UNRELATED_CERTIFICATE,
        Severity.WARNING,
        fingerprint(other.inter),
    ) in _findings(chain)
    assert chain.intermediates == (h.inter,)


def test_depth_is_limited() -> None:
    h = cf.hierarchy()
    chain = _build(h.leaf, h.inter, h.root, max_certs=2)
    assert chain.intermediates == (h.inter,)
    assert not chain.complete


def test_mutually_signed_cas_do_not_loop() -> None:
    a_key, b_key = cf.ec_key(), cf.ec_key()
    a_tmp = cf.make_cert("CA A", a_key.public_key(), issuer_key=a_key, ca=True, san=None)
    b = cf.make_cert("CA B", b_key.public_key(), issuer=a_tmp, issuer_key=a_key, ca=True, san=None)
    a = cf.make_cert("CA A", a_key.public_key(), issuer=b, issuer_key=b_key, ca=True, san=None)
    leaf_key = cf.ec_key()
    leaf = cf.make_cert("leaf", leaf_key.public_key(), issuer=a, issuer_key=a_key)
    chain = _build(leaf, a, b)
    assert chain.intermediates == (a, b)
    assert not chain.complete


def test_sha1_self_signed_root_still_ends_the_chain() -> None:
    root_key, inter_key = cf.rsa_key(), cf.rsa_key(2048, 1)
    root = cf.weak_signed(
        cf.make_cert("Old Root", root_key.public_key(), issuer_key=root_key, ca=True, san=None),
        root_key,
        "sha1",
    )
    inter = cf.make_cert(
        "Inter", inter_key.public_key(), issuer=root, issuer_key=root_key, ca=True, san=None
    )
    leaf_key = cf.ec_key()
    leaf = cf.make_cert("leaf", leaf_key.public_key(), issuer=inter, issuer_key=inter_key)
    chain = _build(leaf, inter, root)
    assert (chain.intermediates, chain.root, chain.complete, chain.unverified) == (
        (inter,),
        root,
        True,
        (),
    )


# --- combined assessment ------------------------------------------------------------------


def _assess(*files: bytes, password: str | None = None, require_key: bool = True):  # type: ignore[no-untyped-def]
    limits = ImportLimits()
    parsed = parse_import(list(files), password, limits)
    return assess(
        parsed, now=NOW, expiring_within_days=30, require_private_key=require_key, limits=limits
    )


def test_assess_accepts_a_complete_import() -> None:
    h = cf.hierarchy()
    result = _assess(cf.pfx(h.leaf_key, h.leaf, [h.root, h.inter]), password=cf.PASSWORD)
    assert result.accepted
    assert result.leaf == h.leaf
    assert result.chain is not None
    assert result.chain.chain_der == [cf.der(h.inter)]
    assert [(f.code, f.severity) for f in result.findings] == [
        (IssueCode.ROOT_NOT_STORED, Severity.INFO)
    ]
    assert "private_key" not in repr(result)


def test_assess_new_certificate_needs_a_key() -> None:
    h = cf.hierarchy()
    result = _assess(cf.pem(h.leaf, h.inter))
    assert not result.accepted
    assert (IssueCode.PRIVATE_KEY_MISSING, Severity.REJECT) in [
        (f.code, f.severity) for f in result.findings
    ]
    assert _assess(cf.pem(h.leaf, h.inter), require_key=False).accepted


def test_assess_without_leaf() -> None:
    h = cf.hierarchy()
    result = _assess(cf.pem(h.inter, h.root))
    assert not result.accepted
    assert result.chain is None


def test_assess_rejects_a_sha1_leaf_without_misleading_chain_warnings() -> None:
    inter_key = cf.rsa_key()
    inter = cf.make_cert("RSA CA", inter_key.public_key(), issuer_key=inter_key, ca=True, san=None)
    leaf_key = cf.ec_key()
    leaf = cf.weak_signed(
        cf.make_cert("leaf", leaf_key.public_key(), issuer=inter, issuer_key=inter_key),
        inter_key,
        "sha1",
    )
    result = _assess(cf.pem(leaf, inter), cf.key_bytes(leaf_key))
    assert not result.accepted
    assert result.chain is not None
    assert result.chain.root == inter
    assert result.chain.unverified == (fingerprint(leaf),)
    assert [(f.code, f.severity) for f in result.findings] == [
        (IssueCode.ROOT_NOT_STORED, Severity.INFO),
        (IssueCode.WEAK_SIGNATURE_ALGORITHM, Severity.REJECT),
    ]


def test_assess_rejects_any_link_without_a_verified_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defence in depth: an unverifiable link is rejected even if no policy check caught it."""
    h = cf.hierarchy()

    def unverified_leaf_link(leaf: x509.Certificate, *args: Any, **kwargs: Any) -> Chain:
        chain = build_chain(leaf, *args, **kwargs)
        return dataclasses.replace(chain, unverified=(fingerprint(leaf),))

    monkeypatch.setattr(assess_module, "build_chain", unverified_leaf_link)
    result = _assess(cf.pem(h.leaf, h.inter, h.root), cf.key_bytes(h.leaf_key))
    assert not result.accepted
    rejects = [(f.code, f.fingerprint) for f in result.findings if f.severity is Severity.REJECT]
    assert rejects == [(IssueCode.UNSUPPORTED_SIGNATURE_ALGORITHM, fingerprint(h.leaf))]
