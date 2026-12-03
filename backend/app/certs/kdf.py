"""Read KDF parameters of PKCS#12 files and encrypted PKCS#8 keys before decrypting them (M2-Q23).

Decrypting runs the KDF with whatever cost the file declares, so the declared iteration counts
and scrypt parameters are read first (DER only, with cryptography's declarative ASN.1) and the
file is refused when they exceed the limits.

What cannot be checked beforehand: bags inside an *encrypted* PKCS#12 SafeContents (their own
KDF parameters, and the size of a key inside) are only visible after decryption. The outer
encryption of that SafeContents is checked here; the rest is left to the import job's time
limit (docs/decisions.md, M2 WP-2).
"""

from typing import Annotated

from cryptography import x509
from cryptography.hazmat import asn1

from app.certs.errors import CertImportError, IssueCode
from app.certs.limits import ImportLimits

OID = x509.ObjectIdentifier

_ID_DATA = "1.2.840.113549.1.7.1"
_ID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
_PKCS8_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
_PBES2 = "1.2.840.113549.1.5.13"
_PBKDF2 = "1.2.840.113549.1.5.12"
_PBMAC1 = "1.2.840.113549.1.5.14"
_SCRYPT = "1.3.6.1.4.1.11591.4.11"
# PKCS#12 PBE (RFC 7292 Appendix C) and PBES1 (RFC 8018): parameters are {salt, iterations}.
_PKCS12_PBE_PREFIX = "1.2.840.113549.1.12.1."
_PBES1 = frozenset("1.2.840.113549.1.5." + n for n in ("1", "3", "4", "6", "10", "11"))


@asn1.sequence
class _AlgorithmIdentifier:
    algorithm: OID
    # Required here: every algorithm read through this type carries parameters.
    parameters: asn1.TLV


@asn1.sequence
class _HmacAlgorithmIdentifier:
    algorithm: OID
    parameters: asn1.Null | None


@asn1.sequence
class _Pbkdf2Params:
    # Only the "specified" salt choice is in use (RFC 8018 A.2).
    salt: bytes
    iteration_count: int
    key_length: int | None
    prf: _HmacAlgorithmIdentifier | None


@asn1.sequence
class _ScryptParams:
    salt: bytes
    cost_parameter: int
    block_size: int
    parallelization_parameter: int
    key_length: int | None


@asn1.sequence
class _Pbes2Params:
    key_derivation_func: _AlgorithmIdentifier
    encryption_scheme: _AlgorithmIdentifier


@asn1.sequence
class _PbeParams:
    salt: bytes
    iterations: int


@asn1.sequence
class _Pbmac1Params:
    key_derivation_func: _AlgorithmIdentifier
    message_auth_scheme: _HmacAlgorithmIdentifier


@asn1.sequence
class _DigestAlgorithmIdentifier:
    algorithm: OID
    parameters: asn1.Null | _Pbmac1Params | None


@asn1.sequence
class _DigestInfo:
    digest_algorithm: _DigestAlgorithmIdentifier
    digest: bytes


@asn1.sequence
class _MacData:
    mac: _DigestInfo
    mac_salt: bytes
    iterations: Annotated[int, asn1.Default(1)]


@asn1.sequence
class _ContentInfo:
    content_type: OID
    content: Annotated[asn1.TLV, asn1.Explicit(0)]


@asn1.sequence
class _Pfx:
    version: int
    auth_safe: _ContentInfo
    mac_data: _MacData | None


@asn1.sequence
class _EncryptedContentInfo:
    content_type: OID
    content_encryption_algorithm: _AlgorithmIdentifier
    encrypted_content: Annotated[bytes | None, asn1.Implicit(0)]


@asn1.sequence
class _EncryptedData:
    version: int
    encrypted_content_info: _EncryptedContentInfo


@asn1.sequence
class _SafeBag:
    bag_id: OID
    bag_value: Annotated[asn1.TLV, asn1.Explicit(0)]
    bag_attributes: asn1.SetOf[asn1.TLV] | None


@asn1.sequence
class _EncryptedPrivateKeyInfo:
    encryption_algorithm: _AlgorithmIdentifier
    encrypted_data: bytes


# SEQUENCE OF types cannot be decoded at the top level, so they are read wrapped in a SEQUENCE.
@asn1.sequence
class _AuthenticatedSafe:
    items: list[_ContentInfo]


@asn1.sequence
class _SafeContents:
    items: list[_SafeBag]


def _der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _wrapped(der: bytes) -> bytes:
    return b"\x30" + _der_length(len(der)) + der


def looks_like_pkcs12(data: bytes) -> bool:
    try:
        asn1.decode_der(_Pfx, data)
    except ValueError:
        return False
    return True


def looks_like_encrypted_pkcs8(data: bytes) -> bool:
    try:
        asn1.decode_der(_EncryptedPrivateKeyInfo, data)
    except ValueError:
        return False
    return True


def check_pkcs12(data: bytes, limits: ImportLimits, *, file_index: int) -> None:
    """Refuse a PKCS#12 file whose visible KDF parameters exceed the limits."""
    try:
        pfx = asn1.decode_der(_Pfx, data)
        if pfx.version != 3 or pfx.auth_safe.content_type.dotted_string != _ID_DATA:
            # Public-key integrity mode (signedData) is not supported.
            raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=file_index)
        if pfx.mac_data is not None:
            _check_mac(pfx.mac_data, limits, file_index)
        auth_safe = asn1.decode_der(
            _AuthenticatedSafe, _wrapped(pfx.auth_safe.content.parse(bytes))
        )
        for info in auth_safe.items:
            kind = info.content_type.dotted_string
            if kind == _ID_ENCRYPTED_DATA:
                encrypted = info.content.parse(_EncryptedData)
                _check_algorithm(
                    encrypted.encrypted_content_info.content_encryption_algorithm,
                    limits,
                    file_index,
                )
            elif kind == _ID_DATA:
                bags = asn1.decode_der(_SafeContents, _wrapped(info.content.parse(bytes)))
                for bag in bags.items:
                    if bag.bag_id.dotted_string == _PKCS8_SHROUDED_KEY_BAG:
                        key = bag.bag_value.parse(_EncryptedPrivateKeyInfo)
                        _check_algorithm(key.encryption_algorithm, limits, file_index)
            else:
                # envelopedData (public-key privacy mode) and anything else.
                raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=file_index)
    except ValueError:
        # Not DER, or a structure outside RFC 7292 as used in practice.
        raise CertImportError(IssueCode.UNPARSEABLE, file=file_index) from None


def check_encrypted_pkcs8(data: bytes, limits: ImportLimits, *, file_index: int) -> None:
    """Refuse an encrypted PKCS#8 key whose KDF parameters exceed the limits."""
    try:
        info = asn1.decode_der(_EncryptedPrivateKeyInfo, data)
        _check_algorithm(info.encryption_algorithm, limits, file_index)
    except ValueError:
        raise CertImportError(IssueCode.UNPARSEABLE, file=file_index) from None


def _check_mac(mac: _MacData, limits: ImportLimits, file_index: int) -> None:
    params = mac.mac.digest_algorithm.parameters
    if mac.mac.digest_algorithm.algorithm.dotted_string == _PBMAC1:
        if not isinstance(params, _Pbmac1Params):
            raise CertImportError(IssueCode.UNPARSEABLE, file=file_index)
        _check_kdf(params.key_derivation_func, limits, file_index)
    # The PKCS#12 MAC key derivation iterates a hash like PBKDF2 does.
    _check_iterations(mac.iterations, limits, file_index)


def _check_algorithm(alg: _AlgorithmIdentifier, limits: ImportLimits, file_index: int) -> None:
    oid = alg.algorithm.dotted_string
    if oid == _PBES2:
        _check_kdf(alg.parameters.parse(_Pbes2Params).key_derivation_func, limits, file_index)
    elif oid.startswith(_PKCS12_PBE_PREFIX) or oid in _PBES1:
        _check_iterations(alg.parameters.parse(_PbeParams).iterations, limits, file_index)
    else:
        raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=file_index)


def _check_kdf(kdf: _AlgorithmIdentifier, limits: ImportLimits, file_index: int) -> None:
    oid = kdf.algorithm.dotted_string
    if oid == _PBKDF2:
        _check_iterations(kdf.parameters.parse(_Pbkdf2Params).iteration_count, limits, file_index)
    elif oid == _SCRYPT:
        params = kdf.parameters.parse(_ScryptParams)
        n, r, p = params.cost_parameter, params.block_size, params.parallelization_parameter
        if n < 2 or r < 1 or p < 1:
            raise CertImportError(IssueCode.UNPARSEABLE, file=file_index)
        if n > limits.scrypt_max_n or r > limits.scrypt_max_r or p > limits.scrypt_max_p:
            raise CertImportError(
                IssueCode.SCRYPT_PARAMETERS_TOO_HIGH,
                file=file_index,
                max_n_log2=limits.scrypt_max_n_log2,
                max_r=limits.scrypt_max_r,
                max_p=limits.scrypt_max_p,
            )
    else:
        raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=file_index)


def _check_iterations(iterations: int, limits: ImportLimits, file_index: int) -> None:
    if iterations < 1:
        raise CertImportError(IssueCode.UNPARSEABLE, file=file_index)
    if iterations > limits.pbkdf2_max_iterations:
        raise CertImportError(
            IssueCode.KDF_ITERATIONS_TOO_HIGH,
            file=file_index,
            limit=limits.pbkdf2_max_iterations,
        )
