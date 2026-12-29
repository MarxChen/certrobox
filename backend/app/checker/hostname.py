"""Host name against the leaf's Subject Alternative Name (M3 WP-3, M3-Q11).

RFC 6125 as browsers apply it today:
- Only the SAN counts; the Common Name is never used (M3-Q11).
- A wildcard is the whole left-most label (``*.example.com``) and matches exactly one label:
  not ``example.com`` itself, not ``a.b.example.com``. Partial wildcards (``f*.example.com``)
  and wildcards over fewer than two labels (``*.com``) never match.
- Comparison is case-insensitive on A-labels (punycode); a trailing dot is ignored.
- An IP address target is compared with the IP address SAN entries only.
"""

import ipaddress

from cryptography import x509
from cryptography.x509.oid import NameOID


def san_names(cert: x509.Certificate) -> tuple[list[str], list[str]] | None:
    """(DNS names, IP addresses) of the SAN, or None when the certificate has no SAN."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    except ValueError:
        # A malformed SAN reads as no usable SAN.
        return None
    dns = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    return dns, ips


def _normalise(name: str) -> str:
    return name.strip().rstrip(".").lower()


def dns_matches(pattern: str, host: str) -> bool:
    pattern, host = _normalise(pattern), _normalise(host)
    if not pattern or not host:
        return False
    if not pattern.startswith("*."):
        return "*" not in pattern and pattern == host
    base = pattern[2:]
    if "*" in base or base.count(".") < 1:
        return False
    head, _, rest = host.partition(".")
    return bool(head) and rest == base


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def host_matches(cert: x509.Certificate, host: str) -> bool | None:
    """True / False, or None when the certificate has no SAN."""
    names = san_names(cert)
    if names is None:
        return None
    dns, ips = names
    if is_ip(host):
        target = ipaddress.ip_address(host.strip("[]"))
        return any(ipaddress.ip_address(ip) == target for ip in ips)
    return any(dns_matches(pattern, host) for pattern in dns)


def named_for(cert: x509.Certificate, host: str) -> bool:
    """A device that picks certificates by server name takes ``cert`` for ``host``: a DNS name of
    the SAN or the Common Name matches (FortiADC 8.0.4 uses both, write probe 6 of 2026-12-29).
    Not a check of the certificate: that is ``host_matches``."""
    dns, _ = san_names(cert) or ([], [])
    common = [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    return not is_ip(host) and any(dns_matches(pattern, host) for pattern in (*dns, *common))


def within(name: str, base: str) -> bool:
    """``name`` is ``base`` or a subdomain of it (name constraints and permitted DNS names).

    A base starting with a dot (``.example.com``) means subdomains only.
    """
    name, base = _normalise(name), base.strip().lower()
    if not base:
        return True
    if base.startswith("."):
        return name.endswith(base)
    base = base.rstrip(".")
    return name == base or name.endswith("." + base)
