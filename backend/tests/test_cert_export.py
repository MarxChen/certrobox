"""Download file builders (M2 WP-4, M2-Q21): pure functions, no database."""

import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from app.certs.export import (
    ExportError,
    KeyFormat,
    PfxAlgorithm,
    PublicFormat,
    key_file,
    public_file,
)
from app.certs.parse import private_key_pkcs8_der
from tests import cert_fixtures as f

PFX_PASSWORD = "pfx-test-pass-0123"
# PKCS#8 PEM marker, split so secret scanners do not read the test as a key.
KEY_BEGIN = b"-----BEGIN " + b"PRIVATE KEY-----"


@pytest.fixture(scope="module")
def h() -> f.Hierarchy:
    return f.hierarchy()


def _pem_blocks(data: bytes) -> list[bytes]:
    return [b"-----BEGIN" + part for part in data.split(b"-----BEGIN")[1:]]


def _key(h: f.Hierarchy, fmt: KeyFormat, **kw: object) -> bytes:
    return key_file(
        fmt,
        f.der(h.leaf),
        [f.der(h.inter)],
        private_key_pkcs8_der(h.leaf_key),
        friendly_name="www",
        **kw,  # type: ignore[arg-type]
    ).data


def test_public_formats(h: f.Hierarchy) -> None:
    leaf, chain = f.der(h.leaf), [f.der(h.inter)]
    cert = public_file(PublicFormat.CERT, leaf, chain)
    assert x509.load_pem_x509_certificates(cert.data) == [h.leaf]
    assert cert.suffix == ".crt"
    assert x509.load_pem_x509_certificates(public_file(PublicFormat.CHAIN, leaf, chain).data) == [
        h.inter
    ]
    full = public_file(PublicFormat.FULLCHAIN, leaf, chain)
    assert x509.load_pem_x509_certificates(full.data) == [h.leaf, h.inter]
    der = public_file(PublicFormat.DER, leaf, chain)
    assert der.data == leaf
    assert der.media_type == "application/pkix-cert"


def test_chain_needs_intermediates(h: f.Hierarchy) -> None:
    with pytest.raises(ExportError) as info:
        public_file(PublicFormat.CHAIN, f.der(h.leaf), [])
    assert info.value.code == "no_intermediates"
    # The full chain of a leaf without intermediates is just the leaf.
    assert x509.load_pem_x509_certificates(
        public_file(PublicFormat.FULLCHAIN, f.der(h.leaf), []).data
    ) == [h.leaf]


def test_key_is_pkcs8_pem(h: f.Hierarchy) -> None:
    data = _key(h, KeyFormat.KEY)
    assert data.startswith(KEY_BEGIN)
    key = serialization.load_pem_private_key(data, password=None)
    assert key.public_key() == h.leaf.public_key()


def test_bundle_order_leaf_intermediates_key(h: f.Hierarchy) -> None:
    blocks = _pem_blocks(_key(h, KeyFormat.BUNDLE))
    assert [b.split(b"\n", 1)[0] for b in blocks] == [
        b"-----BEGIN CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----",
        KEY_BEGIN,
    ]
    assert x509.load_pem_x509_certificate(blocks[0]) == h.leaf
    assert x509.load_pem_x509_certificate(blocks[1]) == h.inter


@pytest.mark.parametrize("algorithm", list(PfxAlgorithm))
def test_pfx_round_trip(h: f.Hierarchy, algorithm: PfxAlgorithm) -> None:
    data = _key(h, KeyFormat.PFX, pfx_password=PFX_PASSWORD, pfx_algorithm=algorithm)
    loaded = pkcs12.load_pkcs12(data, PFX_PASSWORD.encode())
    assert loaded.key is not None
    assert loaded.key.public_key() == h.leaf.public_key()
    assert loaded.cert is not None
    assert loaded.cert.certificate == h.leaf
    assert loaded.cert.friendly_name == b"www"
    # Intermediates only: the root is never stored (chain_der), so never exported.
    assert [c.certificate for c in loaded.additional_certs] == [h.inter]
    with pytest.raises(ValueError, match=r"(?i)password"):
        pkcs12.load_pkcs12(data, b"wrong password!!")


def test_pfx_rsa_key() -> None:
    rsa_h = f.hierarchy()
    key = f.rsa_key()
    leaf = f.make_cert(
        "rsa.example.com", key.public_key(), issuer=rsa_h.inter, issuer_key=rsa_h.inter_key
    )
    data = key_file(
        KeyFormat.PFX,
        f.der(leaf),
        [],
        private_key_pkcs8_der(key),
        friendly_name="rsa",
        pfx_password=PFX_PASSWORD,
    ).data
    loaded = pkcs12.load_pkcs12(data, PFX_PASSWORD.encode())
    assert loaded.key is not None
    assert loaded.key.public_key() == key.public_key()
    assert loaded.additional_certs == []


@pytest.mark.parametrize(
    ("password", "code"),
    [(None, "pfx_password_required"), ("a" * 11, "pfx_password_length"), ("a" * 129, None)],
)
def test_pfx_password_rules(h: f.Hierarchy, password: str | None, code: str | None) -> None:
    with pytest.raises(ExportError) as info:
        _key(h, KeyFormat.PFX, pfx_password=password)
    assert info.value.code == (code or "pfx_password_length")
    assert _key(h, KeyFormat.PFX, pfx_password="a" * 12)
    assert _key(h, KeyFormat.PFX, pfx_password="a" * 128)


def test_errors_and_repr_carry_no_key(h: f.Hierarchy) -> None:
    with pytest.raises(ExportError) as info:
        key_file(KeyFormat.KEY, f.der(h.leaf), [], b"not a key", friendly_name="x")
    assert info.value.code == "key_unreadable"
    assert "not a key" not in str(info.value)
    file = key_file(
        KeyFormat.KEY,
        f.der(h.leaf),
        [],
        private_key_pkcs8_der(h.leaf_key),
        friendly_name="x",
    )
    assert "PRIVATE" not in repr(file)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
@pytest.mark.parametrize("algorithm", list(PfxAlgorithm))
def test_openssl_reads_pfx(h: f.Hierarchy, algorithm: PfxAlgorithm, tmp_path: Path) -> None:
    path = tmp_path / "out.pfx"
    path.write_bytes(_key(h, KeyFormat.PFX, pfx_password=PFX_PASSWORD, pfx_algorithm=algorithm))
    result = subprocess.run(  # noqa: S603 - fixed arguments, test only
        [  # noqa: S607 - openssl from PATH
            "openssl",
            "pkcs12",
            "-in",
            str(path),
            "-passin",
            "env:CRX_TEST_PFX_PASS",
            "-nokeys",
        ],
        capture_output=True,
        env={"CRX_TEST_PFX_PASS": PFX_PASSWORD, "PATH": "/usr/bin:/bin:/usr/local/bin"},
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode()
    assert x509.load_pem_x509_certificates(result.stdout)[0] == h.leaf
