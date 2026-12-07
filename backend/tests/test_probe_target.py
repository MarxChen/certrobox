"""Probe targets (M3 WP-2): the forms of 02 §5.1 and what is refused."""

import ipaddress

import pytest

from app.probe import Target, TargetError, parse_target


@pytest.mark.parametrize(
    ("text", "host", "port", "ip"),
    [
        ("example.com", "example.com", 443, None),
        ("Example.COM.", "example.com", 443, None),
        ("example.com:8443", "example.com", 8443, None),
        ("https://example.com/login?x=1", "example.com", 443, None),
        ("https://example.com:8443/", "example.com", 8443, None),
        ("example.com@192.0.2.10", "example.com", 443, "192.0.2.10"),
        ("example.com@192.0.2.10:8443", "example.com", 8443, "192.0.2.10"),
        ("example.com@[2001:db8::1]:8443", "example.com", 8443, "2001:db8::1"),
        ("example.com@2001:db8::1", "example.com", 443, "2001:db8::1"),
        ("192.0.2.10", "192.0.2.10", 443, None),
        ("192.0.2.10:636", "192.0.2.10", 636, None),
        ("2001:db8::1", "2001:db8::1", 443, None),
        ("[2001:DB8::1]:8443", "2001:db8::1", 8443, None),
        ("農業部.tw", "xn--q6v792fv0a.tw", 443, None),
        ("gis.moa.gov.tw", "gis.moa.gov.tw", 443, None),
    ],
)
def test_accepted_forms(text: str, host: str, port: int, ip: str | None) -> None:
    target = parse_target(text)
    assert (target.host, target.port) == (host, port)
    assert target.ip == (None if ip is None else ipaddress.ip_address(ip))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "a b.example.com",
        "*.example.com",
        "http://example.com",
        "ftp://example.com",
        "example.com:0",
        "example.com:65536",
        "example.com:443x",
        "example.com:",
        "example.com@",
        "example.com:443@192.0.2.10",
        "example.com@not-an-ip",
        "example.com@[2001:db8::1",
        "[2001:db8::1]x",
        "fe80::1%eth0",
        "-bad.example.com",
        "bad-.example.com",
        "under_score.example.com",
        "a" * 64 + ".example.com",
        ".".join(["a" * 60] * 5),
        "x" * 301,
        "https://",
    ],
)
def test_refused(text: str) -> None:
    with pytest.raises(TargetError) as exc:
        parse_target(text)
    assert exc.value.code == "probe_invalid_target"


def test_sni_is_the_name_never_an_address() -> None:
    assert parse_target("example.com@192.0.2.10").sni == "example.com"
    assert parse_target("192.0.2.10").sni is None
    assert parse_target("[2001:db8::1]:443").sni is None


def test_display() -> None:
    assert parse_target("example.com").display() == "example.com:443"
    assert parse_target("example.com@192.0.2.10:8443").display() == "example.com:8443 (192.0.2.10)"
    assert Target(host="2001:db8::1", port=443).display() == "[2001:db8::1]:443"
