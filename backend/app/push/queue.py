"""Queue names and the one way a push job is queued: its id and a trace id, nothing else
(M4-Q02). Secrets are read and decrypted by the worker that runs the job."""

import uuid
from collections.abc import Awaitable, Callable

from arq import ArqRedis

PUSH_JOB_NAME = "push_run"
SWEEP_JOB_NAME = "push_sweep"
CLEANUP_JOB_NAME = "push_cleanup"
# A job no worker started within this time is dropped; the sweep then closes its row as
# ``job_not_started`` (app.push.sweep.STALE_QUEUED).
PUSH_EXPIRES_SECONDS = 30 * 60

Enqueue = Callable[[uuid.UUID, str | None], Awaitable[None]]


def push_payload(job_id: uuid.UUID, trace_id: str | None) -> dict[str, str | None]:
    return {"id": str(job_id), "trace_id": trace_id}


async def enqueue_push(redis: ArqRedis, job_id: uuid.UUID, trace_id: str | None) -> bool:
    """Queue one ``push_job`` row. False when arq refused it (already queued)."""
    job = await redis.enqueue_job(
        PUSH_JOB_NAME,
        push_payload(job_id, trace_id),
        _job_id=f"push:{job_id}",
        _expires=PUSH_EXPIRES_SECONDS,
    )
    return job is not None
