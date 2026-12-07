"""Per-platform chain building and validation (M3 WP-3, M3-Q12, M3-Q13).

Each platform is evaluated on its own: the certificates available are what the server sent
(plus completed intermediates, WP-3b) and the roots of the platform's active trust store
version (the caller passes them; nothing here reads the database, M3-Q01).

Path building (M3-Q12: our own builder, so the report can show each platform's path and why a
path fails; tests compare plain cases with cryptography's verifier):
- From the leaf up, an issuer candidate must match by name (Issuer DN = Subject DN, AKI = SKI
  when both exist) and its key must verify the child's signature. A signature that cannot be
  verified at all (SHA-1 / MD5) still links, with the reason ``signature_unverifiable``.
- A certificate with the same Subject and public key as one of the platform's roots IS that
  root: the path ends there (so an old cross-signed copy of a root the server sends counts as
  reaching the root).
- A path is trusted when it ends at a root and has no reason against it. Several paths: the
  first trusted one (shortest, then the one whose earliest expiry is latest); when none is
  trusted, the one with the fewest reasons is shown.

Checked on every path: validity of the leaf and the intermediates; intermediates are CAs, have
keyCertSign when Key Usage is present, respect pathLenConstraint, allow serverAuth when they
carry an EKU; SHA-1 / MD5 signatures; name constraints (DNS names and IP addresses of the leaf)
of the intermediates and the root; the platform's published constraints for the root
(``trust_store_entry.attrs``, M3-Q13):

| Platform  | Column                                  | Meaning                                   |
| --------- | --------------------------------------- | ----------------------------------------- |
| Mozilla   | Distrust for TLS After Date             | leaf notBefore after that day: distrusted |
| Chrome    | sct_not_after_sec                       | leaf notBefore (stands in for the SCT     |
|           |                                         | time) after it: distrusted                |
| Chrome    | permitted_dns_names                     | leaf names must be under one of them      |
| Microsoft | Microsoft Disabled Date                 | from that day the root is disabled        |
| Microsoft | Microsoft Not Before Date (+ EKU List)  | leaf notBefore after that day: distrusted |
|           |                                         | (when the list is empty or names server   |
|           |                                         | authentication)                           |
| Microsoft | Microsoft Disallow EKU List             | server authentication listed: distrusted  |
| Microsoft | Microsoft TLD Restriction               | leaf names must end in one of the TLDs    |
| Apple     | Apple Applied Constraints               | free text: shown, not applied             |
| Mozilla   | Mozilla Applied Constraints             | free text: shown, not applied             |

Dates in CCADB's reports are month/day/year ("4/15/2026"); other common layouts are read too.
A value that cannot be read is listed in ``unparsed`` and not applied.
"""

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from app.certs.chain import Links
from app.certs.parse import fingerprint
from app.certs.policy import is_ca
from app.checker.certs import allows_server_auth, is_self_signed
from app.checker.hostname import is_ip, san_names, within
from app.checker.report import PlatformReason, PlatformResult

MICROSOFT = "microsoft"
APPLE = "apple"
CHROME = "chrome"
MOZILLA = "mozilla"
ANDROID = "android"
# Same values as app.models.enums.TrustPlatform (a test keeps them equal); kept here so the
# checker does not import the database models.
PLATFORMS = (MICROSOFT, APPLE, CHROME, MOZILLA, ANDROID)

# Bounds on a crafted set of mutually signed CAs.
MAX_DEPTH = 8
MAX_PATHS = 64

# Reason codes.
CERT_EXPIRED = "cert_expired"
CERT_NOT_YET_VALID = "cert_not_yet_valid"
SIGNATURE_UNVERIFIABLE = "signature_unverifiable"
WEAK_SIGNATURE = "weak_signature"
NOT_A_CA = "not_a_ca"
KEY_USAGE_NO_CERT_SIGN = "key_usage_no_cert_sign"
PATH_LENGTH_EXCEEDED = "path_length_exceeded"
EKU_NO_SERVER_AUTH = "eku_no_server_auth"
NAME_CONSTRAINTS_VIOLATED = "name_constraints_violated"
DISTRUSTED_AFTER_DATE = "distrusted_after_date"
ROOT_DISABLED = "root_disabled"
EKU_DISALLOWED = "eku_disallowed"
TLD_NOT_ALLOWED = "tld_not_allowed"
DNS_NAME_NOT_PERMITTED = "dns_name_not_permitted"
NO_TRUSTED_ROOT = "no_trusted_root"
UNTRUSTED_ROOT = "untrusted_root"

# Constraint columns (trust_store_entry.attrs, as published by CCADB).
MOZILLA_DISTRUST_AFTER = "Distrust for TLS After Date"
CHROME_SCT_NOT_AFTER = "sct_not_after_sec"
CHROME_PERMITTED_DNS = "permitted_dns_names"
MS_DISABLED_DATE = "Microsoft Disabled Date"
MS_NOT_BEFORE_DATE = "Microsoft Not Before Date"
MS_NOT_BEFORE_EKU = "Microsoft Not Before EKU List"
MS_DISALLOW_EKU = "Microsoft Disallow EKU List"
MS_TLD_RESTRICTION = "Microsoft TLD Restriction"

_WEAK_HASHES = frozenset({"sha1", "md5"})
_SERVER_AUTH_NAMES = ("server authentication", "1.3.6.1.5.5.7.3.1")
_LIST_SPLIT = re.compile(r"[,;|\s]+")
_DATE_FORMATS = (
    # CCADB's reports (seen on crx-dev 2026-12-07): month/day/year, e.g. "4/15/2026".
    "%m/%d/%Y",
    "%Y.%m.%d",
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%Y %b %d",
    "%Y %B %d",
    "%d %b %Y",
    "%d %B %Y",
    "%b %d %Y",
    "%B %d %Y",
    "%b %d, %Y",
    "%B %d, %Y",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y %b",
    "%Y %B",
)


def _spki(cert: x509.Certificate) -> bytes | None:
    try:
        return cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except (ValueError, UnsupportedAlgorithm):
        return None


def _identity(cert: x509.Certificate) -> tuple[bytes, bytes | None]:
    return cert.subject.public_bytes(), _spki(cert)


@dataclass(frozen=True)
class Anchor:
    """A root of a platform's trust store, with the platform's columns for it."""

    cert: x509.Certificate
    attrs: Mapping[str, str] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return fingerprint(self.cert)


@dataclass(frozen=True)
class PlatformStore:
    platform: str
    anchors: tuple[Anchor, ...]
    version_id: str | None = None


class _Index:
    """A store's roots by identity (Subject + key) and by Subject."""

    def __init__(self, store: PlatformStore) -> None:
        self.by_identity: dict[tuple[bytes, bytes | None], Anchor] = {}
        self.by_subject: dict[bytes, list[Anchor]] = {}
        for anchor in store.anchors:
            identity = _identity(anchor.cert)
            self.by_identity.setdefault(identity, anchor)
            self.by_subject.setdefault(identity[0], []).append(anchor)


@dataclass(frozen=True)
class _Path:
    # Intermediates, issuer of the leaf first (no root).
    chain: tuple[x509.Certificate, ...]
    anchor: Anchor
    # Children whose signature could not be verified.
    unverified: tuple[str, ...]


def _find_paths(
    leaf: x509.Certificate,
    pool: Sequence[x509.Certificate],
    index: _Index,
    links: Links,
) -> tuple[list[_Path], list[x509.Certificate]]:
    """Every path from the leaf to one of the roots, and the untrusted self-signed
    certificates reached."""
    paths: list[_Path] = []
    dead_roots: dict[str, x509.Certificate] = {}

    def walk(
        current: x509.Certificate,
        chain: tuple[x509.Certificate, ...],
        used: frozenset[str],
        unverified: tuple[str, ...],
    ) -> None:
        if len(paths) >= MAX_PATHS or len(chain) >= MAX_DEPTH:
            return
        options: list[tuple[x509.Certificate, Anchor | None]] = [
            (c, index.by_identity.get(_identity(c)))
            for c in pool
            if fingerprint(c) not in used and Links.names_match(current, c)
        ]
        options += [
            (a.cert, a)
            for a in index.by_subject.get(current.issuer.public_bytes(), [])
            if Links.names_match(current, a.cert)
        ]
        seen: set[str] = set()
        for cert, anchor in options:
            key = anchor.sha256 if anchor is not None else fingerprint(cert)
            if key in seen:
                continue
            seen.add(key)
            signature = links.signature(current, cert)
            if signature is False:
                continue
            marks = unverified if signature else (*unverified, fingerprint(current))
            if anchor is not None:
                paths.append(_Path(chain, anchor, marks))
            elif is_self_signed(cert):
                dead_roots[fingerprint(cert)] = cert
            else:
                walk(cert, (*chain, cert), used | {fingerprint(cert)}, marks)

    walk(leaf, (), frozenset({fingerprint(leaf)}), ())
    return paths, list(dead_roots.values())


# --- constraints ----------------------------------------------------------------------------


def parse_date(value: str) -> datetime | None:
    text = " ".join(value.strip().split())
    if not text:
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _end_of_day(day: datetime) -> datetime:
    return day.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)


def _split(value: str) -> list[str]:
    return [v for v in _LIST_SPLIT.split(value.strip()) if v]


def _names_server_auth(value: str) -> bool:
    lowered = value.lower()
    return any(n in lowered for n in _SERVER_AUTH_NAMES)


def _leaf_names(leaf: x509.Certificate, host: str | None) -> tuple[list[str], list[str]]:
    """DNS names and IP addresses the leaf is used for: the host, else its SAN."""
    if host is not None:
        return ([], [host.strip("[]")]) if is_ip(host) else ([host], [])
    names = san_names(leaf)
    return names if names is not None else ([], [])


@dataclass
class _Constraints:
    reasons: list[PlatformReason] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)

    def date(self, attrs: Mapping[str, str], column: str) -> datetime | None:
        value = attrs.get(column, "").strip()
        if not value:
            return None
        day = parse_date(value)
        if day is None:
            self.unparsed.append(column)
        return day


def _platform_constraints(
    platform: str,
    anchor: Anchor,
    leaf: x509.Certificate,
    host: str | None,
    now: datetime,
) -> _Constraints:
    attrs = anchor.attrs
    out = _Constraints()
    root = anchor.sha256
    issued = leaf.not_valid_before_utc
    dns, _ = _leaf_names(leaf, host)

    if platform == MOZILLA:
        day = out.date(attrs, MOZILLA_DISTRUST_AFTER)
        if day is not None and issued >= _end_of_day(day):
            out.reasons.append(PlatformReason(code=DISTRUSTED_AFTER_DATE, sha256=root))
    elif platform == CHROME:
        sct = attrs.get(CHROME_SCT_NOT_AFTER, "").strip()
        if sct:
            try:
                limit = datetime.fromtimestamp(int(sct), UTC)
            except (ValueError, OverflowError, OSError):
                out.unparsed.append(CHROME_SCT_NOT_AFTER)
            else:
                if issued > limit:
                    out.reasons.append(PlatformReason(code=DISTRUSTED_AFTER_DATE, sha256=root))
        permitted = _split(attrs.get(CHROME_PERMITTED_DNS, ""))
        if permitted and not all(any(within(n, p) for p in permitted) for n in dns):
            out.reasons.append(PlatformReason(code=DNS_NAME_NOT_PERMITTED, sha256=root))
    elif platform == MICROSOFT:
        disabled = out.date(attrs, MS_DISABLED_DATE)
        if disabled is not None and now >= disabled:
            out.reasons.append(PlatformReason(code=ROOT_DISABLED, sha256=root))
        not_before = out.date(attrs, MS_NOT_BEFORE_DATE)
        eku_list = attrs.get(MS_NOT_BEFORE_EKU, "").strip()
        applies = not eku_list or _names_server_auth(eku_list)
        if not_before is not None and applies and issued >= _end_of_day(not_before):
            out.reasons.append(PlatformReason(code=DISTRUSTED_AFTER_DATE, sha256=root))
        if _names_server_auth(attrs.get(MS_DISALLOW_EKU, "")):
            out.reasons.append(PlatformReason(code=EKU_DISALLOWED, sha256=root))
        tlds = [t.lstrip(".").lower() for t in _split(attrs.get(MS_TLD_RESTRICTION, ""))]
        if tlds and not all(n.rstrip(".").lower().rsplit(".", 1)[-1] in tlds for n in dns):
            out.reasons.append(PlatformReason(code=TLD_NOT_ALLOWED, sha256=root))
    return out


def _name_constraints_ok(ca: x509.Certificate, leaf: x509.Certificate, host: str | None) -> bool:
    try:
        nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return False
    names = san_names(leaf)
    dns, ips = names if names is not None else ([], [])
    if host is not None:
        if is_ip(host):
            ips = [*ips, host.strip("[]")]
        else:
            dns = [*dns, host]
    # A wildcard SAN is checked by its base name.
    dns = [d[2:] if d.startswith("*.") else d for d in dns]

    def dns_bases(subtrees: Sequence[x509.GeneralName] | None) -> list[str]:
        return [n.value for n in subtrees or [] if isinstance(n, x509.DNSName)]

    def ip_nets(
        subtrees: Sequence[x509.GeneralName] | None,
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [n.value for n in subtrees or [] if isinstance(n, x509.IPAddress)]  # type: ignore[misc]

    permitted_dns, excluded_dns = dns_bases(nc.permitted_subtrees), dns_bases(nc.excluded_subtrees)
    permitted_ip, excluded_ip = ip_nets(nc.permitted_subtrees), ip_nets(nc.excluded_subtrees)
    for name in dns:
        if permitted_dns and not any(within(name, b) for b in permitted_dns):
            return False
        if any(within(name, b) for b in excluded_dns):
            return False
    for text in ips:
        ip = ipaddress.ip_address(text)
        if permitted_ip and not any(ip in net for net in permitted_ip):
            return False
        if any(ip in net for net in excluded_ip):
            return False
    return True


def _weak(cert: x509.Certificate) -> bool:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return True
    return algorithm is not None and algorithm.name in _WEAK_HASHES


def _path_length(ca: x509.Certificate) -> int | None:
    try:
        return ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    except (x509.ExtensionNotFound, ValueError):
        return None


def _cert_sign_allowed(ca: x509.Certificate) -> bool:
    try:
        usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return False
    return usage.key_cert_sign


def _path_reasons(
    platform: str,
    leaf: x509.Certificate,
    path: _Path,
    host: str | None,
    now: datetime,
) -> _Constraints:
    reasons: list[PlatformReason] = []
    certs = [leaf, *path.chain]
    for cert in certs:
        fp = fingerprint(cert)
        if cert.not_valid_after_utc <= now:
            reasons.append(PlatformReason(code=CERT_EXPIRED, sha256=fp))
        elif cert.not_valid_before_utc > now:
            reasons.append(PlatformReason(code=CERT_NOT_YET_VALID, sha256=fp))
        if _weak(cert):
            reasons.append(PlatformReason(code=WEAK_SIGNATURE, sha256=fp))
    reasons += [PlatformReason(code=SIGNATURE_UNVERIFIABLE, sha256=fp) for fp in path.unverified]
    if not allows_server_auth(leaf):
        reasons.append(PlatformReason(code=EKU_NO_SERVER_AUTH, sha256=fingerprint(leaf)))
    for below, ca in enumerate(path.chain):
        fp = fingerprint(ca)
        if not is_ca(ca):
            reasons.append(PlatformReason(code=NOT_A_CA, sha256=fp))
        if not _cert_sign_allowed(ca):
            reasons.append(PlatformReason(code=KEY_USAGE_NO_CERT_SIGN, sha256=fp))
        limit = _path_length(ca)
        if limit is not None and below > limit:
            reasons.append(PlatformReason(code=PATH_LENGTH_EXCEEDED, sha256=fp))
        if not allows_server_auth(ca):
            reasons.append(PlatformReason(code=EKU_NO_SERVER_AUTH, sha256=fp))
    for ca in [*path.chain, path.anchor.cert]:
        if not _name_constraints_ok(ca, leaf, host):
            reasons.append(PlatformReason(code=NAME_CONSTRAINTS_VIOLATED, sha256=fingerprint(ca)))
    constraints = _platform_constraints(platform, path.anchor, leaf, host, now)
    constraints.reasons[:0] = reasons
    return constraints


def _rank(path: _Path, leaf: x509.Certificate) -> tuple[object, ...]:
    """Smaller is better: shortest, then latest earliest expiry, then fingerprints."""
    certs = [leaf, *path.chain, path.anchor.cert]
    earliest = min(c.not_valid_after_utc for c in certs)
    return (len(path.chain), -earliest.timestamp(), tuple(fingerprint(c) for c in certs))


# Columns kept with the root that are not constraints.
_NOT_CONSTRAINTS = frozenset({"CA Owner"})


def _shown_constraints(attrs: Mapping[str, str]) -> dict[str, str]:
    return {
        k: v
        for k, v in sorted(attrs.items())
        if v and not k.endswith(" Status") and k not in _NOT_CONSTRAINTS
    }


def evaluate_platform(
    store: PlatformStore,
    leaf: x509.Certificate,
    pool: Sequence[x509.Certificate],
    *,
    host: str | None,
    now: datetime,
    links: Links | None = None,
) -> PlatformResult:
    if not store.anchors:
        return PlatformResult(
            platform=store.platform, result="not_checked", store_version_id=store.version_id
        )
    links = links or Links()
    paths, dead_roots = _find_paths(leaf, pool, _Index(store), links)
    if not paths:
        reasons = [PlatformReason(code=UNTRUSTED_ROOT, sha256=fingerprint(r)) for r in dead_roots]
        return PlatformResult(
            platform=store.platform,
            result="untrusted",
            reasons=reasons or [PlatformReason(code=NO_TRUSTED_ROOT)],
            store_version_id=store.version_id,
        )
    evaluated = sorted(
        ((p, _path_reasons(store.platform, leaf, p, host, now)) for p in paths),
        key=lambda item: (bool(item[1].reasons), len(item[1].reasons), _rank(item[0], leaf)),
    )
    path, checked = evaluated[0]
    return PlatformResult(
        platform=store.platform,
        result="untrusted" if checked.reasons else "trusted",
        path=[fingerprint(leaf), *(fingerprint(c) for c in path.chain), path.anchor.sha256],
        reasons=checked.reasons,
        store_version_id=store.version_id,
        constraints=_shown_constraints(path.anchor.attrs),
        unparsed=sorted(set(checked.unparsed)),
    )
