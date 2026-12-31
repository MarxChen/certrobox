"""Reading what a target offers, in the worker (M5 WP-2b, W2b-a, approved 2026-12-18).

The API sends only the target's id. The worker reads the target, decrypts its credential
(``app.vault.target_credentials``) and hands a ``discover`` job to the crx-agent over the
channel, like a push (mode A: the agent inside the worker). The agent checks the management
address against its policy and calls the Connector's ``inventory()``: read-only, over the
target's pinned management certificate. The API stores a successful read
(``target_inventory``) and audits every request.

The result carries public names only (``InventoryRecord``), never the credential or device
response text.
"""

import uuid
from datetime import timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.agent.protocol import (
    DiscoverJobMessage,
    DiscoverPayload,
    InventoryRecord,
    JobType,
    Outcome,
    TargetSpec,
)
from app.agent.secrets import Secret
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.models import Target
from app.push import auto_pin
from app.push import service as svc
from app.push.run import CHANNEL_ERROR, VAULT_UNAVAILABLE, PushDeps, _Secrets, open_credential
from app.vault import VaultError

# The agent's deadline for starting the read; the Connector keeps its own time limits.
DEADLINE = timedelta(seconds=30)
# The API waits this long for the worker (several GET requests to the device).
WAIT_SECONDS = 90.0


class InventoryReadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: uuid.UUID
    trace_id: str | None = None


class InventoryReadResult(BaseModel):
    """What the worker answers: the agent's outcome and code, and the read on success.
    ``reason`` is the Connector's own words for a failure (``ConnectorError.detail``: never
    device response text or a secret), for example which request the device refused."""

    outcome: Outcome
    code: str | None = None
    reason: str | None = None
    inventory: InventoryRecord | None = None


def _answer(outcome: Outcome, code: str | None = None) -> dict[str, Any]:
    return InventoryReadResult(outcome=outcome, code=code).model_dump(mode="json")


async def run_inventory_read(deps: PushDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Raises EgressError(code) when the request is invalid or the target is gone; the
    device's own failures come back as the outcome and code."""
    try:
        req = InventoryReadRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    secrets = _Secrets()
    async with deps.sessionmaker() as db:
        target = await db.get(Target, req.target_id)
        if target is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        definition = deps.devices.get(target.kind)
        if definition is None:
            return _answer(Outcome.REJECTED, svc.KIND_UNKNOWN)
        if target.credential_enc is None:
            return _answer(Outcome.REJECTED, svc.CREDENTIAL_MISSING)
        if deps.vault is None:
            return _answer(Outcome.REJECTED, VAULT_UNAVAILABLE)
        try:
            credential = open_credential(deps.vault, target, secrets)
        except VaultError:
            secrets.wipe()
            return _answer(Outcome.REJECTED, VAULT_UNAVAILABLE)
        try:
            now = deps.clock()
            message = DiscoverJobMessage(
                job_id=uuid.uuid4(),
                trace_id=req.trace_id,
                issued_at=now,
                deadline=now + DEADLINE,
                discover=DiscoverPayload(
                    target=TargetSpec(
                        kind=target.kind,
                        host=target.host,
                        port=target.port,
                        ip=None if target.ip is None else str(target.ip),
                        params=dict(target.params),
                        credential=Secret(credential),
                        tls_pins=list(target.tls_pins),
                        auto_pin=auto_pin.allowed(target),
                    )
                ),
            )
        finally:
            secrets.wipe()
    try:
        result = await deps.channel.submit(message)
    except Exception:
        return _answer(Outcome.FAILED_UNCHANGED, CHANNEL_ERROR)
    finally:
        message.wipe()
    if result.repinned is not None:
        async with deps.sessionmaker() as db:
            locked = await db.get(Target, req.target_id, with_for_update=True)
            if locked is not None:
                await auto_pin.apply(
                    db,
                    locked,
                    result.repinned,
                    auto_pin.pins_of(message),
                    now=deps.clock(),
                    trace_id=req.trace_id,
                    trigger=JobType.DISCOVER.value,
                )
            await db.commit()
    return InventoryReadResult(
        outcome=result.outcome,
        code=result.code,
        reason=next((s.detail for s in result.steps if not s.ok), None),
        inventory=result.inventory,
    ).model_dump(mode="json")
