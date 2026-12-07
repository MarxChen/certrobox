"""Real sites (M3 WP-2). Needs the internet: run only when asked,
``uv run pytest -m lab tests/test_probe_lab.py -s`` (on crx-dev; the cloud sandbox cannot
reach these hosts). Prints what each address sent, to compare with a browser or TWCA's tool.
"""

import pytest
from cryptography import x509

from app.core.config import Settings
from app.egress import aia
from app.egress.guard import system_resolver
from app.probe import parse_target, probe

pytestmark = pytest.mark.lab

SITES = ["gis.moa.gov.tw", "www.twca.com.tw", "www.google.com"]


@pytest.mark.parametrize("site", SITES)
async def test_real_site(site: str) -> None:
    settings = Settings(master_key_file=None)
    result = await probe(
        parse_target(site),
        resolver=system_resolver,
        blocked=lambda ip: aia.address_blocked(ip, settings),
        connect_timeout=settings.egress_timeout_seconds,
    )
    print(f"\n{site}: {len(result.addresses)} address(es), error={result.error}")
    for address in result.addresses:
        http = address.http
        print(
            f"  {address.ip}: {address.result} {address.tls_version} {address.cipher}"
            f" server={http.server if http else None!r} protocols={address.protocols}"
        )
        for n, sent in enumerate(address.chain, 1):
            cert = x509.load_der_x509_certificate(sent.der())
            print(f"    {n}. {cert.subject.rfc4514_string()}")
            print(f"       issuer {cert.issuer.rfc4514_string()}  sha256 {sent.sha256[:16]}…")
    assert result.error is None
    assert any(a.result == "ok" and a.chain for a in result.addresses)
