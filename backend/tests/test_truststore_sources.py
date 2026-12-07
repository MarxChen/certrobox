"""Parsing published trust store lists (M3 WP-1, M3-Q03 S1). No network, no database."""

import io
import tarfile

import pytest

from app.models import TrustPlatform
from app.truststore import sources
from app.truststore.sources import TrustStoreError, parse
from tests import truststore_fixtures as t

LIMIT = 8 * 1024 * 1024
CCADB = [p for p in TrustPlatform if p is not TrustPlatform.ANDROID]


@pytest.mark.parametrize("platform", CCADB)
def test_ccadb_report_included_rows(platform: TrustPlatform) -> None:
    a, b, c = t.root("Root A"), t.root("Root B"), t.root("Root C")
    content = t.ccadb_csv(
        platform,
        [
            t.ccadb_row(platform, a),
            t.ccadb_row(platform, b),
            t.ccadb_row(platform, c, status="Removed"),
        ],
    )
    parsed = parse(platform, content, max_bytes=LIMIT)
    assert {r.sha256 for r in parsed.roots} == {t.sha256(a), t.sha256(b)}
    assert (parsed.skipped, parsed.invalid) == (1, 0)
    first = next(r for r in parsed.roots if r.sha256 == t.sha256(a))
    assert first.subject == "CN=Root A"
    assert first.attrs[t.STATUS[platform]] == "Included"
    assert first.attrs["CA Owner"] == "Test Owner"


def test_constraint_columns_are_kept_as_published() -> None:
    cert = t.root("Distrusted")
    row = t.ccadb_row(
        TrustPlatform.MOZILLA,
        cert,
        extra={"Distrust for TLS After Date": "2026.04.15", "SPKI SHA256": "ignored"},
    )
    (parsed,) = parse(
        TrustPlatform.MOZILLA, t.ccadb_csv(TrustPlatform.MOZILLA, [row]), max_bytes=LIMIT
    ).roots
    assert parsed.attrs == {
        "Mozilla Status": "Included",
        "CA Owner": "Test Owner",
        "Distrust for TLS After Date": "2026.04.15",
    }


def test_microsoft_constraints() -> None:
    cert = t.root("MS Root")
    row = t.ccadb_row(
        TrustPlatform.MICROSOFT,
        cert,
        extra={"Microsoft Disabled Date": "2025 Jun 1", "Microsoft TLD Restriction": ".tw"},
    )
    (parsed,) = parse(
        TrustPlatform.MICROSOFT, t.ccadb_csv(TrustPlatform.MICROSOFT, [row]), max_bytes=LIMIT
    ).roots
    assert parsed.attrs["Microsoft Disabled Date"] == "2025 Jun 1"
    assert parsed.attrs["Microsoft TLD Restriction"] == ".tw"


def test_status_is_case_insensitive_and_bom_is_ignored() -> None:
    cert = t.root("Root")
    content = b"\xef\xbb\xbf" + t.ccadb_csv(
        TrustPlatform.APPLE, [t.ccadb_row(TrustPlatform.APPLE, cert, status=" included ")]
    )
    assert len(parse(TrustPlatform.APPLE, content, max_bytes=LIMIT).roots) == 1


def test_fingerprint_with_colons_is_accepted() -> None:
    cert = t.root("Root")
    colons = ":".join(t.sha256(cert)[i : i + 2] for i in range(0, 64, 2)).upper()
    row = t.ccadb_row(TrustPlatform.CHROME, cert, fingerprint=colons)
    content = t.ccadb_csv(TrustPlatform.CHROME, [row])
    assert len(parse(TrustPlatform.CHROME, content, max_bytes=LIMIT).roots) == 1


def test_one_unusable_row_is_tolerated_and_counted() -> None:
    good, other = t.root("Good"), t.root("Other")
    rows = [
        t.ccadb_row(TrustPlatform.MOZILLA, good),
        # The fingerprint belongs to another certificate.
        t.ccadb_row(TrustPlatform.MOZILLA, good, fingerprint=t.sha256(other)),
    ]
    parsed = parse(TrustPlatform.MOZILLA, t.ccadb_csv(TrustPlatform.MOZILLA, rows), max_bytes=LIMIT)
    assert (len(parsed.roots), parsed.invalid) == (1, 1)


def test_more_than_one_unusable_row_refuses_the_list() -> None:
    good = t.root("Good")
    rows = [
        t.ccadb_row(TrustPlatform.MOZILLA, good),
        t.ccadb_row(
            TrustPlatform.MOZILLA,
            t.root("Bad PEM"),
            pem="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ),
        t.ccadb_row(TrustPlatform.MOZILLA, t.root("Bad FP"), fingerprint="zz"),
    ]
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, t.ccadb_csv(TrustPlatform.MOZILLA, rows), max_bytes=LIMIT)
    assert exc.value.code == sources.UNPARSEABLE


def test_missing_columns_is_a_format_error() -> None:
    cert = t.root("Root")
    header = [h for h in t.HEADERS[TrustPlatform.MOZILLA] if h != "Mozilla Status"]
    content = t.ccadb_csv(
        TrustPlatform.MOZILLA, [t.ccadb_row(TrustPlatform.MOZILLA, cert)], header=header
    )
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, content, max_bytes=LIMIT)
    assert exc.value.code == sources.FORMAT


def test_another_platforms_report_is_a_format_error() -> None:
    cert = t.root("Root")
    content = t.ccadb_csv(TrustPlatform.APPLE, [t.ccadb_row(TrustPlatform.APPLE, cert)])
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, content, max_bytes=LIMIT)
    assert exc.value.code == sources.FORMAT


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (b"", sources.FORMAT),
        (b"\xff\xfe\x00garbage", sources.UNPARSEABLE),
        (b"just,a,csv\n1,2,3\n", sources.FORMAT),
    ],
)
def test_unreadable_content(content: bytes, code: str) -> None:
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, content, max_bytes=LIMIT)
    assert exc.value.code == code


def test_nothing_included_is_empty() -> None:
    cert = t.root("Root")
    content = t.ccadb_csv(
        TrustPlatform.MOZILLA, [t.ccadb_row(TrustPlatform.MOZILLA, cert, status="Removed")]
    )
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, content, max_bytes=LIMIT)
    assert exc.value.code == sources.EMPTY


def test_size_limit() -> None:
    cert = t.root("Root")
    content = t.ccadb_csv(TrustPlatform.MOZILLA, [t.ccadb_row(TrustPlatform.MOZILLA, cert)])
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, content, max_bytes=len(content) - 1)
    assert exc.value.code == sources.TOO_LARGE


def test_root_count_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "MAX_ROOTS", 2)
    rows = [t.ccadb_row(TrustPlatform.MOZILLA, t.root(f"R{i}")) for i in range(3)]
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.MOZILLA, t.ccadb_csv(TrustPlatform.MOZILLA, rows), max_bytes=LIMIT)
    assert exc.value.code == sources.TOO_MANY


def test_duplicates_count_once_and_content_hash_ignores_order() -> None:
    a, b = t.root("A"), t.root("B")
    p = TrustPlatform.CHROME
    one = parse(
        p,
        t.ccadb_csv(p, [t.ccadb_row(p, a), t.ccadb_row(p, b), t.ccadb_row(p, a)]),
        max_bytes=LIMIT,
    )
    two = parse(p, t.ccadb_csv(p, [t.ccadb_row(p, b), t.ccadb_row(p, a)]), max_bytes=LIMIT)
    assert len(one.roots) == 2
    assert one.content_sha256 == two.content_sha256
    changed = parse(
        p,
        t.ccadb_csv(
            p,
            [t.ccadb_row(p, a), t.ccadb_row(p, b, extra={"permitted_dns_names": "example.tw"})],
        ),
        max_bytes=LIMIT,
    )
    assert changed.content_sha256 != one.content_sha256


# --- Android -------------------------------------------------------------------------------


def test_android_archive() -> None:
    a, b = t.root("Android A"), t.root("Android B")
    parsed = parse(TrustPlatform.ANDROID, t.android_archive([a, b]), max_bytes=LIMIT)
    assert {r.sha256 for r in parsed.roots} == {t.sha256(a), t.sha256(b)}
    assert (parsed.skipped, parsed.invalid) == (0, 0)
    assert all(r.attrs == {} for r in parsed.roots)


def test_android_pem_text() -> None:
    from tests import cert_fixtures as f

    a, b = t.root("A"), t.root("B")
    parsed = parse(TrustPlatform.ANDROID, f.pem(a) + b"\n" + f.pem(b), max_bytes=LIMIT)
    assert len(parsed.roots) == 2


def test_android_archive_and_pem_have_the_same_content_hash() -> None:
    from tests import cert_fixtures as f

    a, b = t.root("A"), t.root("B")
    archive = parse(TrustPlatform.ANDROID, t.android_archive([a, b]), max_bytes=LIMIT)
    text = parse(TrustPlatform.ANDROID, f.pem(b) + f.pem(a), max_bytes=LIMIT)
    assert archive.content_sha256 == text.content_sha256


def test_android_broken_archive() -> None:
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.ANDROID, b"\x1f\x8b" + b"\x00" * 64, max_bytes=LIMIT)
    assert exc.value.code == sources.UNPARSEABLE


def test_android_archive_member_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "MAX_MEMBER_BYTES", 100)
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.ANDROID, t.android_archive([t.root("A")]), max_bytes=LIMIT)
    assert exc.value.code == sources.TOO_LARGE


def test_android_archive_decompressed_size_counts() -> None:
    """A small archive that expands beyond the limit is refused (zip bomb)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for i in range(4):
            data = b"\x00" * 200_000
            info = tarfile.TarInfo(f"{i}.0")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    content = buf.getvalue()
    assert len(content) < 10_000
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.ANDROID, content, max_bytes=500_000)
    assert exc.value.code == sources.TOO_LARGE


def test_android_too_many_members(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "MAX_ARCHIVE_MEMBERS", 1)
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.ANDROID, t.android_archive([t.root("A"), t.root("B")]), max_bytes=LIMIT)
    assert exc.value.code == sources.TOO_MANY


def test_android_without_certificates_is_empty() -> None:
    with pytest.raises(TrustStoreError) as exc:
        parse(TrustPlatform.ANDROID, b"no certificates here", max_bytes=LIMIT)
    assert exc.value.code == sources.EMPTY


def test_parse_request_entry_point() -> None:
    cert = t.root("Root")
    request = sources.ParseRequest(
        TrustPlatform.MOZILLA,
        t.ccadb_csv(TrustPlatform.MOZILLA, [t.ccadb_row(TrustPlatform.MOZILLA, cert)]),
        LIMIT,
    )
    assert "content" not in repr(request)
    parsed = sources.parse_request(request)
    assert isinstance(parsed, sources.ParsedStore)
    assert len(parsed.roots) == 1
    refused = sources.ParseRequest(TrustPlatform.MOZILLA, b"a,b\n1,2\n", LIMIT)
    assert sources.parse_request(refused) == sources.FORMAT
