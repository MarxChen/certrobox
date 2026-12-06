"""Parsing of uploaded certificate material and the import limits (M2 WP-2 (i), M2-Q10, M2-Q23)."""

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12

from app.certs.errors import CertImportError, IssueCode, Severity
from app.certs.limits import ImportLimits
from app.certs.parse import ParsedImport, fingerprint, parse_import, private_key_pkcs8_der
from app.services.system_settings import SystemSettings
from tests import cert_fixtures as cf

LIMITS = ImportLimits()
PKCS8 = serialization.PrivateFormat.PKCS8
PKCS1 = serialization.PrivateFormat.TraditionalOpenSSL
DER = serialization.Encoding.DER


def _parse(
    *files: bytes, password: str | None = None, limits: ImportLimits = LIMITS
) -> ParsedImport:
    return parse_import(list(files), password, limits)


def _rejected(
    *files: bytes, password: str | None = None, limits: ImportLimits = LIMITS
) -> CertImportError:
    with pytest.raises(CertImportError) as info:
        _parse(*files, password=password, limits=limits)
    return info.value


def _same_key(parsed: ParsedImport, key: object) -> bool:
    assert parsed.private_key is not None
    return private_key_pkcs8_der(parsed.private_key) == private_key_pkcs8_der(key)  # type: ignore[arg-type]


def test_limit_defaults_equal_the_setting_defaults() -> None:
    assert ImportLimits.from_settings(SystemSettings()) == ImportLimits()
    limits = ImportLimits.from_settings(SystemSettings(cert_import_max_certs=4))
    assert limits.max_certs == 4
    assert ImportLimits().scrypt_max_n == 2**20


# --- formats ------------------------------------------------------------------------------


def test_pem_combined_in_one_file() -> None:
    h = cf.hierarchy()
    combined = cf.pem(h.leaf, h.inter) + cf.key_bytes(h.leaf_key)
    parsed = _parse(b"Bag Attributes: ignored text\n" + combined)
    assert parsed.certificates == (h.leaf, h.inter)
    assert _same_key(parsed, h.leaf_key)


def test_pem_in_separate_files_and_der() -> None:
    h = cf.hierarchy()
    parsed = _parse(cf.der(h.leaf), cf.pem(h.inter), cf.key_bytes(h.leaf_key, PKCS8, DER))
    assert parsed.certificates == (h.leaf, h.inter)
    assert _same_key(parsed, h.leaf_key)


@pytest.mark.parametrize("encoding", [serialization.Encoding.PEM, serialization.Encoding.DER])
def test_p7b(encoding: serialization.Encoding) -> None:
    h = cf.hierarchy()
    parsed = _parse(cf.p7b(h.leaf, h.inter, h.root, encoding=encoding))
    assert set(parsed.certificates) == {h.leaf, h.inter, h.root}
    assert parsed.private_key is None


@pytest.mark.parametrize("legacy", [False, True], ids=["aes256", "3des"])
def test_pfx(legacy: bool) -> None:
    h = cf.hierarchy()
    parsed = _parse(cf.pfx(h.leaf_key, h.leaf, [h.inter], legacy=legacy), password=cf.PASSWORD)
    assert parsed.certificates == (h.leaf, h.inter)
    assert _same_key(parsed, h.leaf_key)


@pytest.mark.parametrize("legacy", [False, True], ids=["aes256", "3des"])
def test_ber_pfx(legacy: bool) -> None:
    # Windows and Java export BER: indefinite lengths, chunked OCTET STRINGs. The outer layer
    # keeps the MAC valid; converting the inside too needs a file without a MAC.
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, [h.inter], legacy=legacy)
    for ber in (cf.to_ber(data), cf.to_ber(cf.without_mac(data), nested=True)):
        assert ber[:2] == b"\x30\x80"
        parsed = _parse(ber, password=cf.PASSWORD)
        assert parsed.certificates == (h.leaf, h.inter)
        assert _same_key(parsed, h.leaf_key)
        assert parsed.formats == ("pkcs12",)


def test_ber_pfx_is_decrypted_from_its_der_encoding(monkeypatch: pytest.MonkeyPatch) -> None:
    # The bytes checked for KDF parameters are the bytes decrypted.
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf)
    seen: list[bytes] = []
    original = pkcs12.load_pkcs12

    def spy(blob: bytes, password: bytes | None):  # type: ignore[no-untyped-def]
        seen.append(blob)
        return original(blob, password)

    monkeypatch.setattr(pkcs12, "load_pkcs12", spy)
    _parse(cf.to_ber(data), password=cf.PASSWORD)
    _parse(data, password=cf.PASSWORD)
    assert seen == [data, data]


def test_ber_pfx_wrong_password() -> None:
    h = cf.hierarchy()
    ber = cf.to_ber(cf.pfx(h.leaf_key, h.leaf))
    assert _rejected(ber).code is IssueCode.PASSWORD_REQUIRED
    assert _rejected(ber, password="wrong").code is IssueCode.WRONG_PASSWORD


def test_pfx_without_password() -> None:
    h = cf.hierarchy()
    parsed = _parse(cf.pfx(h.leaf_key, h.leaf, password=None))
    assert parsed.certificates == (h.leaf,)


def test_pfx_password_required_and_wrong() -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf)
    assert _rejected(data).code is IssueCode.PASSWORD_REQUIRED
    assert _rejected(data, password="wrong").code is IssueCode.WRONG_PASSWORD


@pytest.mark.parametrize(
    ("fmt", "encoding"),
    [
        (PKCS8, serialization.Encoding.PEM),
        (PKCS8, DER),
        (PKCS1, serialization.Encoding.PEM),
        (PKCS1, DER),
    ],
)
def test_rsa_key_formats(
    fmt: serialization.PrivateFormat, encoding: serialization.Encoding
) -> None:
    key = cf.rsa_key()
    parsed = _parse(cf.key_bytes(key, fmt, encoding))
    assert _same_key(parsed, key)


@pytest.mark.parametrize("encoding", [serialization.Encoding.PEM, serialization.Encoding.DER])
def test_sec1_ec_key(encoding: serialization.Encoding) -> None:
    key = cf.ec_key(ec.SECP384R1())
    parsed = _parse(cf.key_bytes(key, PKCS1, encoding))
    assert _same_key(parsed, key)


@pytest.mark.parametrize(
    ("fmt", "encoding"),
    [(PKCS8, serialization.Encoding.PEM), (PKCS8, DER), (PKCS1, serialization.Encoding.PEM)],
    ids=["pkcs8-pem", "pkcs8-der", "legacy-pem"],
)
def test_encrypted_keys(fmt: serialization.PrivateFormat, encoding: serialization.Encoding) -> None:
    key = cf.ec_key()
    data = cf.key_bytes(key, fmt, encoding, password=cf.PASSWORD)
    assert _same_key(_parse(data, password=cf.PASSWORD), key)
    assert _rejected(data).code is IssueCode.PASSWORD_REQUIRED
    assert _rejected(data, password="wrong").code is IssueCode.WRONG_PASSWORD


def test_private_key_is_normalized_to_pkcs8_der() -> None:
    key = cf.rsa_key()
    parsed = _parse(cf.key_bytes(key, PKCS1))
    assert parsed.private_key is not None
    loaded = serialization.load_der_private_key(private_key_pkcs8_der(parsed.private_key), None)
    assert loaded.private_numbers() == key.private_numbers()  # type: ignore[union-attr]


def test_duplicates_are_merged() -> None:
    h = cf.hierarchy()
    parsed = _parse(
        cf.pfx(h.leaf_key, h.leaf, [h.inter]),
        cf.pem(h.leaf),
        cf.key_bytes(h.leaf_key),
        password=cf.PASSWORD,
    )
    assert parsed.certificates == (h.leaf, h.inter)
    assert [(f.code, f.severity, f.fingerprint) for f in parsed.findings] == [
        (IssueCode.DUPLICATE_CERTIFICATE, Severity.INFO, fingerprint(h.leaf))
    ]


def test_two_different_private_keys_are_rejected() -> None:
    error = _rejected(cf.key_bytes(cf.ec_key()), cf.key_bytes(cf.ec_key()))
    assert error.code is IssueCode.MULTIPLE_PRIVATE_KEYS


@pytest.mark.parametrize(
    "data",
    [b"not a certificate", b"\x30\x03\x02\x01\x01", b"-----BEGIN CERTIFICATE-----\nAAAA\n"],
    ids=["text", "der", "unterminated-pem"],
)
def test_unparseable(data: bytes) -> None:
    error = _rejected(cf.pem(cf.hierarchy().leaf), data)
    assert error.code is IssueCode.UNPARSEABLE
    assert error.detail == {"file": 1}


def test_broken_pem_block() -> None:
    error = _rejected(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert error.code is IssueCode.UNPARSEABLE


def test_unsupported_pem_block() -> None:
    csr = b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
    error = _rejected(csr)
    assert error.code is IssueCode.UNSUPPORTED_PEM_BLOCK
    assert error.detail == {"file": 0, "label": "CERTIFICATE REQUEST"}


@pytest.mark.parametrize("files", [[], [b"", b"  \n"]], ids=["none", "blank"])
def test_empty_import(files: list[bytes]) -> None:
    with pytest.raises(CertImportError) as info:
        parse_import(files, None, LIMITS)
    assert info.value.code is IssueCode.EMPTY_IMPORT


# --- limits (M2-Q23) ----------------------------------------------------------------------


def test_too_many_files() -> None:
    leaf = cf.pem(cf.hierarchy().leaf)
    limits = ImportLimits(max_files=2)
    assert len(_parse(leaf, leaf, limits=limits).certificates) == 1
    error = _rejected(leaf, leaf, leaf, limits=limits)
    assert (error.code, error.detail) == (IssueCode.TOO_MANY_FILES, {"limit": 2})


def test_import_too_large() -> None:
    leaf = cf.pem(cf.hierarchy().leaf)
    limits = ImportLimits(max_bytes=len(leaf) * 2)
    _parse(leaf, leaf, limits=limits)
    error = _rejected(leaf, leaf + b"\n", limits=limits)
    assert error.code is IssueCode.IMPORT_TOO_LARGE


def test_too_many_certificates_counts_p7b_and_pfx_contents() -> None:
    h = cf.hierarchy()
    limits = ImportLimits(max_certs=2)
    _parse(cf.p7b(h.leaf, h.inter, encoding=DER), limits=limits)
    error = _rejected(cf.p7b(h.leaf, h.inter, h.root, encoding=DER), limits=limits)
    assert (error.code, error.detail) == (IssueCode.TOO_MANY_CERTIFICATES, {"limit": 2})
    error = _rejected(
        cf.pfx(h.leaf_key, h.leaf, [h.inter, h.root]), password=cf.PASSWORD, limits=limits
    )
    assert error.code is IssueCode.TOO_MANY_CERTIFICATES


def test_password_too_long() -> None:
    limits = ImportLimits(password_max_length=64)
    leaf = cf.pem(cf.hierarchy().leaf)
    _parse(leaf, password="x" * 64, limits=limits)
    error = _rejected(leaf, password="x" * 65, limits=limits)
    assert error.code is IssueCode.PASSWORD_TOO_LONG


def test_rsa_key_too_large_is_refused_before_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    key = cf.rsa_key(4096)
    limits = ImportLimits(rsa_max_bits=3072)
    validations: list[bool] = []
    original = serialization.load_der_private_key

    def spy(data: bytes, password: bytes | None, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        validations.append(not kwargs.get("unsafe_skip_rsa_key_validation", False))
        return original(data, password, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(serialization, "load_der_private_key", spy)
    error = _rejected(cf.key_bytes(key, PKCS8, DER), limits=limits)
    assert (error.code, error.detail) == (IssueCode.RSA_KEY_TOO_LARGE, {"file": 0, "limit": 3072})
    assert validations == [False]  # loaded without validation only, then refused


def test_rsa_certificate_key_too_large() -> None:
    key = cf.rsa_key(4096)
    cert = cf.make_cert("big", key.public_key(), issuer_key=key)
    error = _rejected(cf.pem(cert), limits=ImportLimits(rsa_max_bits=3072))
    assert error.code is IssueCode.RSA_KEY_TOO_LARGE


def _no_decryption(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("decryption attempted")

    monkeypatch.setattr(pkcs12, "load_pkcs12", refuse)
    monkeypatch.setattr(serialization, "load_der_private_key", refuse)


def test_pfx_kdf_iterations_checked_before_decryption(monkeypatch: pytest.MonkeyPatch) -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, rounds=5000)
    # Within the limit, it is decrypted.
    _parse(data, password=cf.PASSWORD, limits=ImportLimits(pbkdf2_max_iterations=5000))
    _no_decryption(monkeypatch)
    error = _rejected(data, password=cf.PASSWORD, limits=ImportLimits(pbkdf2_max_iterations=4999))
    assert (error.code, error.detail) == (
        IssueCode.KDF_ITERATIONS_TOO_HIGH,
        {"file": 0, "limit": 4999},
    )


def test_legacy_pfx_kdf_iterations_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, legacy=True, rounds=5000)
    _no_decryption(monkeypatch)
    error = _rejected(data, password=cf.PASSWORD, limits=ImportLimits(pbkdf2_max_iterations=4000))
    assert error.code is IssueCode.KDF_ITERATIONS_TOO_HIGH


@pytest.mark.parametrize("nested", [False, True], ids=["outer", "nested"])
def test_ber_pfx_kdf_iterations_checked_before_decryption(
    monkeypatch: pytest.MonkeyPatch, nested: bool
) -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, legacy=True, rounds=5000)
    ber = cf.to_ber(cf.without_mac(data), nested=True) if nested else cf.to_ber(data)
    _no_decryption(monkeypatch)
    error = _rejected(ber, password=cf.PASSWORD, limits=ImportLimits(pbkdf2_max_iterations=4000))
    assert error.code is IssueCode.KDF_ITERATIONS_TOO_HIGH


def test_pfx_mac_iterations_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    h = cf.hierarchy()
    # cryptography always writes 2048 MAC iterations.
    data = cf.pfx(h.leaf_key, h.leaf, rounds=1000)
    _no_decryption(monkeypatch)
    error = _rejected(data, password=cf.PASSWORD, limits=ImportLimits(pbkdf2_max_iterations=2000))
    assert error.code is IssueCode.KDF_ITERATIONS_TOO_HIGH


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (cf.pbes2_pbkdf2_key(1_000_001), IssueCode.KDF_ITERATIONS_TOO_HIGH),
        (cf.pkcs12_pbe_key(1_000_001), IssueCode.KDF_ITERATIONS_TOO_HIGH),
        (cf.pbes2_scrypt_key(2**21, 8, 1), IssueCode.SCRYPT_PARAMETERS_TOO_HIGH),
        (cf.pbes2_scrypt_key(2**20, 9, 1), IssueCode.SCRYPT_PARAMETERS_TOO_HIGH),
        (cf.pbes2_scrypt_key(2**20, 8, 2), IssueCode.SCRYPT_PARAMETERS_TOO_HIGH),
        (cf.unknown_encryption_key(), IssueCode.UNSUPPORTED_ENCRYPTION),
    ],
    ids=["pbkdf2", "pkcs12-pbe", "scrypt-n", "scrypt-r", "scrypt-p", "unknown"],
)
def test_encrypted_key_kdf_checked_before_decryption(
    monkeypatch: pytest.MonkeyPatch, data: bytes, code: IssueCode
) -> None:
    _no_decryption(monkeypatch)
    error = _rejected(data, password=cf.PASSWORD)
    assert error.code is code
    pem = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n%s-----END ENCRYPTED PRIVATE KEY-----\n" % (
        base64.encodebytes(data)
    )
    assert _rejected(pem, password=cf.PASSWORD).code is code


@pytest.mark.parametrize(
    "data",
    [cf.pbes2_pbkdf2_key(1_000_000), cf.pbes2_scrypt_key(2**20, 8, 1)],
    ids=["pbkdf2", "scrypt"],
)
def test_kdf_at_the_limit_is_attempted(data: bytes) -> None:
    # Junk ciphertext: passes the parameter check, then fails to decrypt.
    assert _rejected(data, password=cf.PASSWORD).code is IssueCode.WRONG_PASSWORD


# --- secrets stay out of errors and results -----------------------------------------------


def test_password_and_key_never_in_errors_or_repr() -> None:
    h = cf.hierarchy()
    key_pem = cf.key_bytes(h.leaf_key)
    secret_hex = private_key_pkcs8_der(h.leaf_key).hex()
    error = _rejected(cf.pfx(h.leaf_key, h.leaf), key_pem, password="wrong-" + cf.PASSWORD)
    for text in (str(error), repr(error), repr(error.detail), repr(error.as_finding())):
        assert cf.PASSWORD not in text
        assert "wrong-" not in text
    assert error.__cause__ is None
    assert error.__suppress_context__

    parsed = _parse(cf.pem(h.leaf), key_pem)
    text = repr(parsed)
    assert "private_key" not in text
    assert secret_hex not in text
    assert key_pem.decode() not in text

    encrypted = cf.key_bytes(h.leaf_key, password=cf.PASSWORD)
    with pytest.raises(CertImportError) as info:
        _parse(encrypted, password="also-wrong")
    assert "also-wrong" not in repr(info.value) + str(info.value)


def test_pkcs12_loader_receives_password_as_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    h = cf.hierarchy()
    seen: list[bytes | None] = []
    original = pkcs12.load_pkcs12

    def spy(data: bytes, password: bytes | None):  # type: ignore[no-untyped-def]
        seen.append(password)
        return original(data, password)

    monkeypatch.setattr(pkcs12, "load_pkcs12", spy)
    _parse(cf.pfx(h.leaf_key, h.leaf), password=cf.PASSWORD)
    assert seen == [cf.PASSWORD.encode()]
