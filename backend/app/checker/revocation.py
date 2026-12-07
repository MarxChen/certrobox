"""Revocation status of a certificate (02 section 5.3, M3-Q14): OCSP first, CRL as fallback.

Pure functions: build the OCSP request, judge an OCSP response or a CRL for one certificate
and its issuer. Downloading is the worker's job (``app.egress.revocation``), through the egress
address guard; nothing here connects anywhere.

OCSP (RFC 6960 / RFC 5019):
- CertID with SHA-1, as responders expect (an identifier, not a signature).
- The response must be "successful", name this certificate (serial, issuer name and key
  hashes), be signed by the issuer itself or by a responder certificate the issuer signed
  that carries the OCSP Signing EKU and is valid now, and be fresh: ``thisUpdate`` not in the
  future, ``nextUpdate`` (when present) not in the past, both with five minutes of slack;
  without ``nextUpdate``, ``thisUpdate`` within seven days.
- No nonce (most public responders ignore it).

CRL (RFC 5280): issuer name equal to the certificate's issuer, signature verified with the
issuer's key, ``nextUpdate`` not in the past (five minutes of slack). Delta and indirect CRLs
are not used.
"""

import base64
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import quote

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
)

from app.certs.parse import fingerprint
from app.checker.report import RevocationResult

SKEW = timedelta(minutes=5)
NO_NEXT_UPDATE_MAX_AGE = timedelta(days=7)
# RFC 5019: GET when the encoded request fits in 255 bytes.
GET_MAX = 255
OCSP_CONTENT_TYPE = "application/ocsp-request"
URL_SCHEMES = ("http://", "https://")

Status = Literal["good", "revoked", "unknown"]

# Why the status is unknown.
NO_URL = "revocation_no_url"
ISSUER_MISSING = "revocation_issuer_missing"
OCSP_UNPARSEABLE = "ocsp_unparseable"
OCSP_NOT_SUCCESSFUL = "ocsp_not_successful"
OCSP_WRONG_CERTIFICATE = "ocsp_wrong_certificate"
OCSP_BAD_SIGNATURE = "ocsp_bad_signature"
OCSP_STALE = "ocsp_stale"
OCSP_UNKNOWN = "ocsp_unknown"
CRL_UNPARSEABLE = "crl_unparseable"
CRL_WRONG_ISSUER = "crl_wrong_issuer"
CRL_BAD_SIGNATURE = "crl_bad_signature"
CRL_STALE = "crl_stale"


class Judgement:
    """The outcome for one certificate from one source."""

    def __init__(
        self,
        status: Status,
        reason: str | None = None,
        revoked_at: datetime | None = None,
    ) -> None:
        self.status: Status = status
        self.reason = reason
        self.revoked_at = revoked_at

    def result(
        self, cert: x509.Certificate, method: Literal["ocsp", "crl"] | None
    ) -> RevocationResult:
        return RevocationResult(
            sha256=fingerprint(cert),
            status=self.status,
            method=method,
            reason=self.reason,
            revoked_at=self.revoked_at,
        )


def _access_urls(cert: x509.Certificate) -> list[str]:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    return [
        d.access_location.value
        for d in aia
        if d.access_method == AuthorityInformationAccessOID.OCSP
        and isinstance(d.access_location, x509.UniformResourceIdentifier)
    ]


def ocsp_urls(cert: x509.Certificate) -> list[str]:
    return [u for u in _access_urls(cert) if u.lower().startswith(URL_SCHEMES)]


def crl_urls(cert: x509.Certificate) -> list[str]:
    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    urls: list[str] = []
    for point in points:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier) and name.value.lower().startswith(
                URL_SCHEMES
            ):
                urls.append(name.value)
    return urls


def ocsp_request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, issuer, hashes.SHA1())  # noqa: S303 - CertID, RFC 6960
        .build()
        .public_bytes(serialization.Encoding.DER)
    )


def ocsp_get_url(base: str, request: bytes) -> str | None:
    """The GET form (RFC 5019) when the whole URL is short enough, else None (use POST)."""
    encoded = quote(base64.b64encode(request).decode("ascii"), safe="")
    url = base.rstrip("/") + "/" + encoded
    return url if len(url) <= GET_MAX else None


def _verify(signer: x509.Certificate, signature: bytes, data: bytes, algorithm: object) -> bool:
    try:
        key = signer.public_key()
        if not isinstance(algorithm, hashes.HashAlgorithm):
            return False
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(algorithm))
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def _responder_matches(response: ocsp.OCSPResponse, cert: x509.Certificate) -> bool:
    if response.responder_name is not None:
        return response.responder_name == cert.subject
    if response.responder_key_hash is not None:
        # RFC 6960 KeyHash: SHA-1 of the subjectPublicKey bits, the same value as RFC 5280's
        # method-1 key identifier.
        try:
            digest = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest
        except (ValueError, UnsupportedAlgorithm):
            return False
        return response.responder_key_hash == digest
    return False


def _delegated_ok(responder: x509.Certificate, issuer: x509.Certificate, now: datetime) -> bool:
    try:
        responder.verify_directly_issued_by(issuer)
        eku = responder.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm, x509.ExtensionNotFound):
        return False
    valid = responder.not_valid_before_utc - SKEW <= now <= responder.not_valid_after_utc + SKEW
    return valid and ExtendedKeyUsageOID.OCSP_SIGNING in eku


def check_ocsp(
    data: bytes, cert: x509.Certificate, issuer: x509.Certificate, *, now: datetime
) -> Judgement:
    try:
        response = ocsp.load_der_ocsp_response(data)
    except ValueError:
        return Judgement("unknown", OCSP_UNPARSEABLE)
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return Judgement("unknown", OCSP_NOT_SUCCESSFUL)
    try:
        request = ocsp.load_der_ocsp_request(ocsp_request(cert, issuer))
        single = next(
            (
                r
                for r in response.responses
                if r.serial_number == cert.serial_number
                and r.issuer_key_hash == request.issuer_key_hash
                and r.issuer_name_hash == request.issuer_name_hash
            ),
            None,
        )
    except ValueError:
        return Judgement("unknown", OCSP_UNPARSEABLE)
    if single is None:
        return Judgement("unknown", OCSP_WRONG_CERTIFICATE)

    signers = [issuer] if _responder_matches(response, issuer) else []
    signers += [
        c
        for c in response.certificates
        if _responder_matches(response, c) and _delegated_ok(c, issuer, now)
    ]
    try:
        algorithm = response.signature_hash_algorithm
    except UnsupportedAlgorithm:
        algorithm = None
    if not any(
        _verify(s, response.signature, response.tbs_response_bytes, algorithm) for s in signers
    ):
        return Judgement("unknown", OCSP_BAD_SIGNATURE)

    this_update = single.this_update_utc
    next_update = single.next_update_utc
    if this_update > now + SKEW:
        return Judgement("unknown", OCSP_STALE)
    if next_update is not None and next_update < now - SKEW:
        return Judgement("unknown", OCSP_STALE)
    if next_update is None and this_update < now - NO_NEXT_UPDATE_MAX_AGE:
        return Judgement("unknown", OCSP_STALE)

    status = single.certificate_status
    if status == ocsp.OCSPCertStatus.GOOD:
        return Judgement("good")
    if status == ocsp.OCSPCertStatus.REVOKED:
        reason = single.revocation_reason
        return Judgement(
            "revoked", reason.name if reason is not None else None, single.revocation_time_utc
        )
    return Judgement("unknown", OCSP_UNKNOWN)


def load_crl(data: bytes) -> x509.CertificateRevocationList | None:
    for loader in (x509.load_der_x509_crl, x509.load_pem_x509_crl):
        try:
            return loader(data)
        except ValueError:
            continue
    return None


def check_crl(
    crl: x509.CertificateRevocationList | None,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    *,
    now: datetime,
) -> Judgement:
    if crl is None:
        return Judgement("unknown", CRL_UNPARSEABLE)
    if crl.issuer != cert.issuer:
        return Judgement("unknown", CRL_WRONG_ISSUER)
    try:
        key = issuer.public_key()
        valid = isinstance(key, rsa.RSAPublicKey | ec.EllipticCurvePublicKey) and (
            crl.is_signature_valid(key)
        )
    except (ValueError, TypeError, UnsupportedAlgorithm):
        valid = False
    if not valid:
        return Judgement("unknown", CRL_BAD_SIGNATURE)
    next_update = crl.next_update_utc
    if next_update is not None and next_update < now - SKEW:
        return Judgement("unknown", CRL_STALE)
    revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if revoked is None:
        return Judgement("good")
    reason: str | None = None
    try:
        ext = revoked.extensions.get_extension_for_class(x509.CRLReason)
        reason = ext.value.reason.name
    except (x509.ExtensionNotFound, ValueError):
        reason = None
    return Judgement("revoked", reason, revoked.revocation_date_utc)
