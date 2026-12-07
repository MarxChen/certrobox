"""What a probe reports (M3 WP-2). JSON-serializable, shared by the checker (WP-3), stored
inspection results (WP-4) and the crx-agent's checks around a push (M4).

Only public information: the certificates the server sent, the TLS versions, the HTTP status
and ``Server`` header, the page title. Errors are codes (and the TLS alert name), never
exception text.
"""

import base64
import hashlib
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Per-address results.
OK = "ok"
NOT_ALLOWED = "egress_not_allowed"
UNREACHABLE = "egress_unreachable"
TIMEOUT = "egress_timeout"
HANDSHAKE_FAILED = "probe_handshake_failed"
NO_CERTIFICATE = "probe_no_certificate"

ProtocolSupport = Literal["supported", "unsupported", "unknown"]
PROTOCOLS = ("tls1_0", "tls1_1", "tls1_2", "tls1_3")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SentCert(_Model):
    """One certificate as the server sent it (DER, base64)."""

    der_b64: str
    sha256: str

    @classmethod
    def from_der(cls, der: bytes) -> "SentCert":
        return cls(
            der_b64=base64.b64encode(der).decode("ascii"), sha256=hashlib.sha256(der).hexdigest()
        )

    def der(self) -> bytes:
        return base64.b64decode(self.der_b64)


class HttpInfo(_Model):
    """The answer to ``GET /``: raw material for guessing the server type (WP-3)."""

    status: int | None = None
    server: str | None = None
    # Host and path of a redirect; the query is dropped (it may carry tokens).
    location: str | None = None
    title: str | None = None


class AddressResult(_Model):
    ip: str
    result: str
    tls_version: str | None = None
    cipher: str | None = None
    # In the order the server sent them.
    chain: list[SentCert] = Field(default_factory=list)
    # The server sent more than the probe keeps.
    chain_truncated: bool = False
    protocols: dict[str, ProtocolSupport] = Field(default_factory=dict)
    http: HttpInfo | None = None
    # OpenSSL's reason for a failed handshake, e.g. "tlsv1_alert_handshake_failure", or
    # "connection_reset" when the connection was reset or closed twice during the handshake.
    alert: str | None = None


class ProbeResult(_Model):
    host: str
    port: int
    ip: str | None = None
    sni: str | None = None
    started_at: datetime
    finished_at: datetime
    addresses: list[AddressResult] = Field(default_factory=list)
    # Resolved but not connected to (over the address limit).
    skipped_addresses: list[str] = Field(default_factory=list)
    # The whole probe failed (no address to try), e.g. the name did not resolve.
    error: str | None = None

    def to_payload(self) -> dict[str, object]:
        return self.model_dump(mode="json")

    @classmethod
    def from_payload(cls, payload: dict[str, object]) -> "ProbeResult":
        return cls.model_validate(payload)
