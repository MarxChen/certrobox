"""Revocation downloads for the inspection (M3 WP-3b, M3-Q14), run by the worker only.

For each (certificate, issuer) of an expected chain: OCSP at the certificate's AIA OCSP URLs
first; when there is none, it fails or answers "unknown", the CRL Distribution Points. The
judging is ``app.checker.revocation``; this module only downloads, through the same address
guard as AIA (``app.egress.aia.fetch``: loopback, metadata and the platform's Docker range are
refused; http and https only; no proxy).

Limits: at most ``MAX_URLS`` downloads and ``JOB_SECONDS`` for one inspection; OCSP answers up
to 64 KiB, CRLs up to 10 MiB (larger: unknown, ``revocation_too_large``). A CRL downloaded once
is reused for the other certificates of the same inspection.
"""

import asyncio
from collections.abc import Mapping, Sequence
from datetime import datetime

from cryptography import x509

from app.certs.parse import fingerprint
from app.checker import revocation as judge
from app.checker.report import RevocationResult
from app.core.config import Settings
from app.egress import aia
from app.egress.guard import Resolver

MAX_URLS = 6
JOB_SECONDS = 20.0
OCSP_MAX_BYTES = 64 * 1024
CRL_MAX_BYTES = 10 * 1024 * 1024
CRL_TIMEOUT_SECONDS = 15.0

TIMEOUT = "egress_timeout"
BUDGET_EXHAUSTED = "revocation_budget_exhausted"
# Download failures, named for this use (the AIA codes would read oddly here).
_CODES = {
    aia.HTTP_ERROR: "revocation_http_error",
    aia.TOO_MANY_REDIRECTS: "revocation_http_error",
    aia.TOO_LARGE: "revocation_too_large",
    aia.UNSUPPORTED_SCHEME: "revocation_unsupported_scheme",
}


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_URLS

    def take(self) -> bool:
        if self.left <= 0:
            return False
        self.left -= 1
        return True


class _Checker:
    def __init__(self, settings: Settings, resolver: Resolver, now: datetime) -> None:
        self.settings = settings
        self.resolver = resolver
        self.now = now
        self.budget = _Budget()
        self.crls: dict[str, x509.CertificateRevocationList | str | None] = {}
        self.done: dict[tuple[str, str], RevocationResult] = {}

    async def _fetch(
        self, url: str, *, max_bytes: int, seconds: float | None, post: tuple[bytes, str] | None
    ) -> bytes | str:
        """The body, or a failure code."""
        if not self.budget.take():
            return BUDGET_EXHAUSTED
        try:
            return await aia.fetch(
                url,
                self.settings,
                self.resolver,
                max_bytes=max_bytes,
                timeout_seconds=seconds,
                post=post,
            )
        except aia.AiaFailure as exc:
            return _CODES.get(exc.code, exc.code)

    async def _ocsp(
        self, cert: x509.Certificate, issuer: x509.Certificate
    ) -> judge.Judgement | None:
        """The OCSP judgement, or None when there is no OCSP URL."""
        urls = judge.ocsp_urls(cert)
        if not urls:
            return None
        request = judge.ocsp_request(cert, issuer)
        last = judge.Judgement("unknown", judge.NO_URL)
        for url in urls[:2]:
            get = judge.ocsp_get_url(url, request)
            body = await self._fetch(
                get or url,
                max_bytes=OCSP_MAX_BYTES,
                seconds=None,
                post=None if get else (request, judge.OCSP_CONTENT_TYPE),
            )
            if isinstance(body, str):
                last = judge.Judgement("unknown", body)
                continue
            last = judge.check_ocsp(body, cert, issuer, now=self.now)
            if last.status != "unknown":
                return last
        return last

    async def _crl(
        self, cert: x509.Certificate, issuer: x509.Certificate
    ) -> judge.Judgement | None:
        urls = judge.crl_urls(cert)
        if not urls:
            return None
        last = judge.Judgement("unknown", judge.NO_URL)
        for url in urls[:2]:
            if url not in self.crls:
                body = await self._fetch(
                    url, max_bytes=CRL_MAX_BYTES, seconds=CRL_TIMEOUT_SECONDS, post=None
                )
                self.crls[url] = body if isinstance(body, str) else judge.load_crl(body)
            loaded = self.crls[url]
            if isinstance(loaded, str):
                last = judge.Judgement("unknown", loaded)
                continue
            last = judge.check_crl(loaded, cert, issuer, now=self.now)
            if last.status != "unknown":
                return last
        return last

    async def check(
        self, cert: x509.Certificate, issuer: x509.Certificate | None
    ) -> RevocationResult:
        if issuer is None:
            return judge.Judgement("unknown", judge.ISSUER_MISSING).result(cert, None)
        key = (fingerprint(cert), fingerprint(issuer))
        if key in self.done:
            return self.done[key]
        ocsp = await self._ocsp(cert, issuer)
        result: RevocationResult
        if ocsp is not None and ocsp.status != "unknown":
            result = ocsp.result(cert, "ocsp")
        else:
            crl = await self._crl(cert, issuer)
            if crl is not None and (crl.status != "unknown" or ocsp is None):
                result = crl.result(cert, "crl")
            elif ocsp is not None:
                result = ocsp.result(cert, "ocsp")
            else:
                result = judge.Judgement("unknown", judge.NO_URL).result(cert, None)
        self.done[key] = result
        return result


async def check_chains(
    chains: Mapping[str, Sequence[tuple[x509.Certificate, x509.Certificate | None]]],
    *,
    settings: Settings,
    resolver: Resolver,
    now: datetime,
) -> dict[str, list[RevocationResult]]:
    """Results per address (the key the caller chose), leaf first. Certificates whose turn
    comes after the time limit are unknown (``egress_timeout``)."""
    checker = _Checker(settings, resolver, now)
    results: dict[str, list[RevocationResult]] = {k: [] for k in chains}
    try:
        async with asyncio.timeout(JOB_SECONDS):
            for key, pairs in chains.items():
                for cert, issuer in pairs:
                    results[key].append(await checker.check(cert, issuer))
    except TimeoutError:
        for key, pairs in chains.items():
            for cert, _ in pairs[len(results[key]) :]:
                results[key].append(judge.Judgement("unknown", TIMEOUT).result(cert, None))
    return results
