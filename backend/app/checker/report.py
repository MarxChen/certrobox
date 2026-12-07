"""What the checker reports (M3 WP-3). JSON-serializable, shared by stored inspection results
(WP-4), the result page (WP-6) and the crx-agent's checks around a push (M4).

Only public information: certificates, names, dates, fixed codes. Never exception text.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["error", "warning", "info"]
Verdict = Literal["ok", "warning", "error"]
# Role of a certificate the server sent.
SentRole = Literal["leaf", "intermediate", "cross", "root", "extra"]
# Where a certificate of the expected chain comes from.
ChainSource = Literal["sent", "aia", "trust_store"]
PlatformOutcome = Literal["trusted", "untrusted", "not_checked"]
# Same values as the probe's ProtocolSupport (app/probe/result.py).
ProtocolSupport = Literal["supported", "unsupported", "unknown"]

DetailValue = str | int | bool | None | list[str]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CheckFinding(_Model):
    code: str
    severity: Severity
    # SHA-256 of the certificate concerned, when there is one.
    sha256: str | None = None
    detail: dict[str, DetailValue] = Field(default_factory=dict)


class CertInfo(_Model):
    """One certificate mentioned by the report (sent, completed or a platform's root)."""

    sha256: str
    der_b64: str
    subject: str
    issuer: str
    # Upper-case hex, as most tools show it.
    serial: str
    not_before: datetime
    not_after: datetime
    # For example "RSA 2048", "EC secp256r1".
    key: str
    # Hash of the signature algorithm ("sha256"), or the OID when unknown.
    signature_hash: str
    is_ca: bool
    self_signed: bool
    san_dns: list[str] = Field(default_factory=list)
    san_ip: list[str] = Field(default_factory=list)


class SentEntry(_Model):
    # 1-based position in what the server sent.
    position: int
    # 1-based position in the expected chain; None when the certificate is not on it.
    expected_position: int | None
    sha256: str
    role: SentRole


class ChainEntry(_Model):
    sha256: str
    role: Literal["leaf", "intermediate", "root"]
    source: ChainSource


class PlatformReason(_Model):
    code: str
    sha256: str | None = None


class PlatformResult(_Model):
    platform: str
    result: PlatformOutcome
    # Leaf first, ending with the platform's root; empty when no path reached a root.
    path: list[str] = Field(default_factory=list)
    reasons: list[PlatformReason] = Field(default_factory=list)
    store_version_id: str | None = None
    # Constraints the platform publishes for the root used and that are shown, not applied
    # (free text), plus applied ones, as published.
    constraints: dict[str, str] = Field(default_factory=dict)
    # Constraint columns whose value could not be read (not applied).
    unparsed: list[str] = Field(default_factory=list)


class RevocationResult(_Model):
    """Revocation status of one certificate of the expected chain (M3-Q14, WP-3b)."""

    sha256: str
    status: Literal["good", "revoked", "unknown"]
    method: Literal["ocsp", "crl"] | None = None
    # Why the status is unknown (a code), or the revocation reason as published.
    reason: str | None = None
    revoked_at: datetime | None = None


class ServerGuess(_Model):
    # A fixed code ("fortigate", "nginx", ...) or "unknown".
    type: str
    # Which HTTP field decided: "server", "title" or "location"; None for unknown.
    evidence: Literal["server", "title", "location"] | None = None


class PolicyResult(_Model):
    """One replacement policy that applies to this address (M3 WP-5): "done" when the new
    intermediate, the expected chain and the issue date all hold and the chain is correct."""

    policy_id: str
    # The policy's name at inspection time (the report is a snapshot).
    name: str
    status: Literal["done", "not_done"]
    # Fixed codes, empty when done.
    reasons: list[str] = Field(default_factory=list)


class AddressReport(_Model):
    ip: str | None
    # The probe's per-address result ("ok", "egress_timeout", ...); "file" for file checks.
    probe_result: str
    # The negotiated version ("TLSv1.3") and the support of each version ("tls1_0" ...
    # "tls1_3") as the probe found them (02 section 5.2 step 2); empty for file checks and in
    # results stored before WP-6a.
    tls_version: str | None = None
    protocols: dict[str, ProtocolSupport] = Field(default_factory=dict)
    verdict: Verdict
    certificates: list[CertInfo] = Field(default_factory=list)
    sent: list[SentEntry] = Field(default_factory=list)
    expected_chain: list[ChainEntry] = Field(default_factory=list)
    platforms: list[PlatformResult] = Field(default_factory=list)
    # Leaf first, then each intermediate (roots are not checked); empty until checked (WP-3b).
    revocation: list[RevocationResult] = Field(default_factory=list)
    server: ServerGuess | None = None
    findings: list[CheckFinding] = Field(default_factory=list)
    # Replacement policies that apply (WP-5); they do not change the verdict (M3-Q23).
    policies: list[PolicyResult] = Field(default_factory=list)


class InspectionReport(_Model):
    host: str | None
    port: int | None
    sni: str | None
    checked_at: datetime
    verdict: Verdict
    addresses: list[AddressReport] = Field(default_factory=list)
    # Findings about the target as a whole (no address checked, leaves differ...).
    findings: list[CheckFinding] = Field(default_factory=list)

    def to_payload(self) -> dict[str, object]:
        return self.model_dump(mode="json")

    @classmethod
    def from_payload(cls, payload: dict[str, object]) -> "InspectionReport":
        return cls.model_validate(payload)


def verdict_of(findings: list[CheckFinding]) -> Verdict:
    severities = {f.severity for f in findings}
    if "error" in severities:
        return "error"
    if "warning" in severities:
        return "warning"
    return "ok"
