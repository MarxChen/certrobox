"""BER -> DER re-encoding of PKCS#12 files before their KDF parameters are read.

docs/decisions.md, "PKCS#12 的 BER 編碼" (2026-12-06).
"""

import pytest

from app.certs.kdf import ber_to_der, pkcs12_der
from tests import cert_fixtures as cf


def test_der_is_returned_unchanged() -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, [h.inter])
    assert ber_to_der(data) == data
    assert pkcs12_der(data) == data


@pytest.mark.parametrize("chunk", [1, 7, 512])
def test_ber_round_trips_to_the_original_der(chunk: int) -> None:
    h = cf.hierarchy()
    data = cf.pfx(h.leaf_key, h.leaf, [h.inter], legacy=True)
    ber = cf.to_ber(data, chunk=chunk)
    assert ber != data
    assert ber_to_der(ber) == data
    assert pkcs12_der(ber) == data


def test_definite_length_constructed_octet_string_is_joined() -> None:
    ber = cf.tlv(0x24, cf.octets(b"ab") + cf.tlv(0x24, cf.octets(b"c")) + cf.octets(b""))
    assert ber_to_der(ber) == cf.octets(b"abc")


def test_set_elements_are_sorted() -> None:
    ber = b"\x31\x80" + cf.integer(5) + cf.integer(1) + b"\x00\x00"
    assert ber_to_der(ber) == cf.tlv(0x31, cf.integer(1) + cf.integer(5))


def test_primitive_contents_are_not_looked_into() -> None:
    # An OCTET STRING holding a BER encoding stays as it is (a PKCS#12 MAC covers it).
    inner = b"\x30\x80" + cf.integer(1) + b"\x00\x00"
    assert ber_to_der(cf.octets(inner)) == cf.octets(inner)


def test_not_pkcs12() -> None:
    h = cf.hierarchy()
    assert pkcs12_der(cf.der(h.leaf)) is None
    assert pkcs12_der(b"\x30\x80" + cf.integer(3) + b"\x00\x00") is None
    assert pkcs12_der(b"not asn.1") is None


def _deep(levels: int) -> bytes:
    return b"\x30\x80" * levels + cf.integer(1) + b"\x00\x00" * levels


@pytest.mark.parametrize(
    "data",
    [
        cf.integer(1) + b"\x00",  # trailing data
        b"\x30\x80" + cf.integer(1),  # no end-of-contents
        b"\x30\x80\x00",  # truncated
        b"\x30\x03" + cf.integer(1) + b"\x00",  # child runs past its parent
        b"\x30\x05" + cf.integer(1),  # length past the end
        b"\x04\x80\x00\x00",  # indefinite length on a primitive
        b"\x1f\x81\x00\x00",  # high tag number
        b"\x00\x00",  # end-of-contents where an element is expected
        b"\x04\x85\x00\x00\x00\x00\x01\x00",  # 5-byte length
        b"\x24\x80" + cf.integer(1) + b"\x00\x00",  # constructed OCTET STRING with an INTEGER
        b"\x23\x80" + cf.tlv(0x03, b"\x00") + b"\x00\x00",  # constructed BIT STRING
        b"\x2c\x80" + cf.tlv(0x0C, b"a") + b"\x00\x00",  # constructed UTF8String
        _deep(40),
        b"",
    ],
    ids=[
        "trailing",
        "no-eoc",
        "truncated",
        "overrun",
        "past-end",
        "primitive-indefinite",
        "high-tag",
        "bare-eoc",
        "long-length",
        "octets-with-integer",
        "bit-string",
        "utf8-string",
        "too-deep",
        "empty",
    ],
)
def test_malformed_ber_is_refused(data: bytes) -> None:
    with pytest.raises(ValueError, match="BER"):
        ber_to_der(data)


def test_nesting_up_to_the_limit() -> None:
    assert ber_to_der(_deep(32)).startswith(b"\x30")
