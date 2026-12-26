""" "SSL Check now" for one binding (M4 WP-4c, F-6, approved 2026-12-09 11:05).

The API sends only the binding's id (and the server's name, M5 WP-4m); the worker reads the
binding and its target, works out the SSL Check address (``app.push.check_address``) and makes
one read-only TLS handshake through ``app.probe``: no HTTP request, no credential, nothing
changed on the device. The address must pass the built-in agent's policy, like a push (C-1):
inside ``CRX_AGENT_DEVICE_NETWORKS`` and not blocked by the platform's guard. The API stores the
result on the binding and audits it.
"""

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.models import Binding, BindingCheck, Target
from app.probe import probe
from app.probe.result import OK
from app.probe.target import TargetError, parse_target
from app.push.check_address import check_address
from app.push.run import AGENT_CONNECT_TIMEOUT, PushDeps, agent_policy

# Enough for a device that answers slowly; the API waits a little longer.
DEADLINE_SECONDS = 20.0
# No address to check (not the management service and no SSL Check address).
CHECK_NOT_SET = "binding_check_not_set"


class BindingCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    binding_id: uuid.UUID
    # One of the servers that share the certificate (``binding_check``, M5 WP-4m).
    server: str | None = None


class CheckedAddress(BaseModel):
    ip: str
    result: str
    fingerprint: str | None = None


class BindingCheckResult(BaseModel):
    """What the SSL Check address presented (fingerprints only, no device text)."""

    address: str
    addresses: list[CheckedAddress]
    error: str | None = None

    def measured(self) -> tuple[str | None, str]:
        """(leaf fingerprint, check_result): the leaf when every address that answered sent the
        same one, else None and why (the first failure's code, or ``mixed``)."""
        leaves = {a.fingerprint for a in self.addresses if a.result == OK and a.fingerprint}
        if len(leaves) == 1:
            return next(iter(leaves)), OK
        if len(leaves) > 1:
            return None, "mixed"
        failures = [a.result for a in self.addresses if a.result != OK]
        return None, failures[0] if failures else (self.error or "probe_no_certificate")


async def run_binding_check(deps: PushDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Raises EgressError(code) when the request is invalid, the binding is gone or has no
    SSL Check address; network problems are reported per address."""
    try:
        req = BindingCheckRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with deps.sessionmaker() as db:
        binding = await db.get(Binding, req.binding_id)
        target = None if binding is None else await db.get(Target, binding.target_id)
        if binding is None or target is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        if req.server is None:
            address = check_address(binding, target, deps.devices.get(target.kind))
        else:
            row = await db.get(BindingCheck, (binding.id, req.server))
            address = None if row is None else row.confirm
    if address is None:
        raise EgressError(CHECK_NOT_SET)
    try:
        where = parse_target(address)
    except TargetError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    policy = deps.policy or agent_policy(deps.settings)
    result = await probe(
        where,
        resolver=deps.resolver,
        blocked=lambda ip: not policy.allows(ip),
        connect_timeout=AGENT_CONNECT_TIMEOUT,
        deadline_seconds=DEADLINE_SECONDS,
        details=False,
    )
    addresses = [
        CheckedAddress(
            ip=a.ip,
            result=a.result,
            fingerprint=a.chain[0].sha256 if a.result == OK and a.chain else None,
        )
        for a in result.addresses
    ]
    return BindingCheckResult(address=address, addresses=addresses, error=result.error).model_dump(
        mode="json"
    )
