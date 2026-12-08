"""Reading a target's management certificate for pinning (M4-Q16 / W5-b, WP-5a).

The API sends only the target's id; the worker reads the target's registered address from the
database and makes one read-only TLS handshake through ``app.probe`` (no HTTP request, no
credential). The address must pass the built-in agent's policy, like a push: inside
``CRX_AGENT_DEVICE_NETWORKS`` and not blocked by the platform's guard. The person then confirms
the fingerprints (``PUT /api/targets/{id}/pins``); nothing is pinned here.
"""

import uuid
from datetime import datetime
from typing import Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict

from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.models import Target
from app.probe import probe
from app.probe.result import OK
from app.probe.target import Target as ProbeTarget
from app.push.run import AGENT_CONNECT_TIMEOUT, PushDeps, agent_policy

# Enough for a device that answers slowly; the API waits a little longer.
DEADLINE_SECONDS = 20.0


class PinsFetchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: uuid.UUID


class PinCandidate(BaseModel):
    """What one address of the management API presented (public information only)."""

    ip: str
    result: str
    fingerprint: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_after: datetime | None = None


class PinsFetchResult(BaseModel):
    host: str
    port: int
    addresses: list[PinCandidate]
    error: str | None = None


def _candidate(ip: str, result: str, leaf_der: bytes | None, sha256: str | None) -> PinCandidate:
    if leaf_der is None:
        return PinCandidate(ip=ip, result=result)
    subject: str | None = None
    issuer: str | None = None
    not_after: datetime | None = None
    try:
        cert = x509.load_der_x509_certificate(leaf_der)
        subject, issuer = cert.subject.rfc4514_string(), cert.issuer.rfc4514_string()
        not_after = cert.not_valid_after_utc
    except ValueError:
        pass
    return PinCandidate(
        ip=ip,
        result=result,
        fingerprint=sha256,
        subject=subject,
        issuer=issuer,
        not_after=not_after,
    )


async def run_pins_fetch(deps: PushDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Read what the target's management API presents. Raises EgressError(code) when the
    request is invalid or the target is gone; network problems are reported per address."""
    try:
        req = PinsFetchRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with deps.sessionmaker() as db:
        target = await db.get(Target, req.target_id)
        if target is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        where = ProbeTarget(host=target.host, port=target.port, ip=target.ip)
    policy = deps.policy or agent_policy(deps.settings)
    result = await probe(
        where,
        resolver=deps.resolver,
        blocked=lambda ip: not policy.allows(ip),
        connect_timeout=AGENT_CONNECT_TIMEOUT,
        deadline_seconds=DEADLINE_SECONDS,
        details=False,
    )
    addresses = []
    for address in result.addresses:
        leaf = address.chain[0] if address.result == OK and address.chain else None
        addresses.append(
            _candidate(
                address.ip,
                address.result,
                None if leaf is None else leaf.der(),
                None if leaf is None else leaf.sha256,
            )
        )
    return PinsFetchResult(
        host=result.host, port=result.port, addresses=addresses, error=result.error
    ).model_dump(mode="json")
