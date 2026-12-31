"""Request / response models for push jobs (M4 WP-2b).

The push request has no field for fault injection (W2-g): faults reach the agent only when a
lab test calls the worker function itself. Job records carry the agent's result, which has no
secrets (``app.agent.protocol.ResultMessage``).
"""

import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, StringConstraints

from app.agent.protocol import Outcome
from app.api.target_schemas import ScopeUsage
from app.models.push import PushJobType, PushStatus, PushTrigger

REASON_MAX = 500


class PushIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Default: the certificate's current version.
    version_id: uuid.UUID | None = None
    # M4-Q15: push even if the device could not be rolled back (audited).
    accept_no_rollback: bool = False
    # M5 WP-4t (T-1): the SSL Check neither stops nor rolls back this push (audited).
    force: bool = False


class UnlockIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=REASON_MAX)
    ]


class PushJobOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    site_id: uuid.UUID
    job_type: PushJobType
    status: PushStatus
    outcome: Outcome | None
    code: str | None
    trigger: PushTrigger
    target_id: uuid.UUID
    target_name: str
    target_kind: str
    service: str
    # The binding's scope when the job was created (M5 WP-1).
    scope: dict[str, Any] = {}
    binding_id: uuid.UUID
    certificate_id: uuid.UUID
    # For the push history (WP-4b); null only if the row could not be read.
    certificate_name: str | None = None
    version_id: uuid.UUID
    version_no: int | None = None
    requested_by: uuid.UUID | None
    retry_of: uuid.UUID | None
    attempt: int
    accept_no_rollback: bool
    force: bool = False
    pre_fingerprint: str | None
    post_fingerprint: str | None
    next_retry_at: datetime | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    # Where the scope is used according to the target's last device read, which may be newer
    # than the job; None when that does not tell (M5 WP-4j).
    usage: ScopeUsage | None = None
    # The binding adds the scope's entry instead of replacing one (M5 WP-4k); False once the
    # binding is gone.
    adds_entry: bool = False


class PushStepOut(BaseModel):
    seq: int
    step: str
    started_at: datetime
    finished_at: datetime
    ok: bool
    code: str | None
    detail: str | None


class PushJobDetail(PushJobOut):
    steps: list[PushStepOut]
    result: dict[str, Any] | None


class PushJobPage(BaseModel):
    items: list[PushJobOut]
    total: int
