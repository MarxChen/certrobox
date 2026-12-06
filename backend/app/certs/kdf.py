"""Read KDF parameters of PKCS#12 files and encrypted PKCS#8 keys before decrypting them (M2-Q23).

Decrypting runs the KDF with whatever cost the file declares, so the declared iteration counts
and scrypt parameters are read first (with cryptography's declarative ASN.1, which reads DER)
and the file is refused when they exceed the limits.

PKCS#12 files are often BER-encoded (indefinite lengths, OCTET STRINGs split into chunks), as
Windows and Java export them. ``pkcs12_der`` re-encodes the outer PFX structure in DER; that
DER file is what gets checked and then decrypted. The AuthenticatedSafe inside it is covered
by the MAC, so its bytes stay as they are (still BER) and only a DER copy is read for the
parameters here (docs/decisions.md, "PKCS#12 的 BER 編碼").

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


# BER -> DER (X.690 8.1, 10.1, 10.2). Deliberately narrow: only what PKCS#12 encoders emit.
_MAX_BER_DEPTH = 32
_TAG_OCTET_STRING = 0x04
_TAG_CONSTRUCTED_OCTET_STRING = 0x24
_TAG_SET = 0x31
_CONSTRUCTED = 0x20
_CLASS_MASK = 0xC0
_HIGH_TAG_NUMBER = 0x1F
_INDEFINITE = 0x80
_EOC = b"\x00\x00"


def ber_to_der(data: bytes) -> bytes:
    """Re-encode one BER element in DER. Raises ValueError for anything else.

    Indefinite lengths become definite, constructed OCTET STRINGs are joined into one primitive
    OCTET STRING and SET elements are sorted. Primitive contents are copied as they are (an
    OCTET STRING holding another encoding is not looked into). Refused: high tag numbers,
    lengths over 4 bytes, constructed universal types other than SEQUENCE, SET and OCTET
    STRING, nesting deeper than 32 levels, and trailing data.
    """
    der, end = _ber_element(data, 0, 0)
    if end != len(data):
        raise ValueError("trailing data after the BER element")
    return der


def _ber_element(data: bytes, pos: int, depth: int) -> tuple[bytes, int]:
    if depth > _MAX_BER_DEPTH:
        raise ValueError("BER nesting too deep")
    if pos + 2 > len(data):
        raise ValueError("truncated BER element")
    tag = data[pos]
    if tag == 0 or tag & _HIGH_TAG_NUMBER == _HIGH_TAG_NUMBER:
        raise ValueError("unsupported BER tag")
    constructed = bool(tag & _CONSTRUCTED)
    first = data[pos + 1]
    pos += 2
    length: int | None
    if first == _INDEFINITE:
        if not constructed:
            raise ValueError("BER indefinite length on a primitive element")
        length = None
    elif first < _INDEFINITE:
        length = first
    else:
        size = first & 0x7F
        if size > 4 or pos + size > len(data):
            raise ValueError("unsupported BER length")
        length = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    if length is not None and pos + length > len(data):
        raise ValueError("BER length past the end of the data")

    if not constructed and length is not None:  # a primitive always has a length (above)
        content = data[pos : pos + length]
        return bytes([tag]) + _der_length(len(content)) + content, pos + length

    if tag & _CLASS_MASK == 0 and tag not in (0x30, _TAG_SET, _TAG_CONSTRUCTED_OCTET_STRING):
        raise ValueError("unsupported constructed BER type")
    children: list[bytes] = []
    end = None if length is None else pos + length
    while True:
        if end is None:
            if data[pos : pos + 2] == _EOC:
                pos += 2
                break
        elif pos == end:
            break
        child, pos = _ber_element(data, pos, depth + 1)
        if end is not None and pos > end:
            raise ValueError("BER element overruns its parent")
        children.append(child)

    if tag == _TAG_CONSTRUCTED_OCTET_STRING:
        chunks = []
        for child in children:
            if child[0] != _TAG_OCTET_STRING:
                raise ValueError("BER constructed OCTET STRING holds another type")
            chunks.append(_der_content(child))
        content = b"".join(chunks)
        return bytes([_TAG_OCTET_STRING]) + _der_length(len(content)) + content, pos
    if tag == _TAG_SET:
        children.sort()
    content = b"".join(children)
    return bytes([tag]) + _der_length(len(content)) + content, pos


def _der_content(der: bytes) -> bytes:
    """The contents octets of one DER element produced by ``_ber_element``."""
    first = der[1]
    start = 2 if first < _INDEFINITE else 2 + (first & 0x7F)
    return der[start:]


def pkcs12_der(data: bytes) -> bytes | None:
    """``data`` re-encoded in DER when it is a PKCS#12 file (DER or BER), otherwise None."""
    try:
        der = ber_to_der(data)
        asn1.decode_der(_Pfx, der)
    except ValueError:
        return None
    return der


def _decode_inner[T](cls: type[T], data: bytes) -> T:
    """Decode a SEQUENCE OF carried in an OCTET STRING; it may be BER (see the module docs)."""
    return asn1.decode_der(cls, _wrapped(ber_to_der(data)))


def looks_like_encrypted_pkcs8(data: bytes) -> bool:
    try:
        asn1.decode_der(_EncryptedPrivateKeyInfo, data)
    except ValueError:
        return False
    return True


def check_pkcs12(data: bytes, limits: ImportLimits, *, file_index: int) -> None:
    """Refuse a PKCS#12 file whose visible KDF parameters exceed the limits.

    ``data`` is the DER PFX from ``pkcs12_der``.
    """
    try:
        pfx = asn1.decode_der(_Pfx, data)
        if pfx.version != 3 or pfx.auth_safe.content_type.dotted_string != _ID_DATA:
            # Public-key integrity mode (signedData) is not supported.
            raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=file_index)
        if pfx.mac_data is not None:
            _check_mac(pfx.mac_data, limits, file_index)
        auth_safe = _decode_inner(_AuthenticatedSafe, pfx.auth_safe.content.parse(bytes))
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
                bags = _decode_inner(_SafeContents, info.content.parse(bytes))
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
