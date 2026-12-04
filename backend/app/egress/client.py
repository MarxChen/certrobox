"""API side of outbound requests: hand them to the worker and wait.

Login requests go to ``AUTH_QUEUE``, served by its own arq worker with its own concurrency, so
logins never wait behind pushes or scans. Chain completion (M2 WP-5) goes to the general queue.
Jobs expire shortly after the API stops waiting, so a backlog never runs stale requests.
"""

import asyncio
import math
import uuid
from typing import Any, Protocol

from arq import ArqRedis, create_pool
from arq.jobs import Job

from app.core.config import Settings
from app.egress.errors import (
    AIA_UNAVAILABLE,
    AIA_WAIT_TIMEOUT,
    EGRESS_TIMEOUT,
    EGRESS_UNAVAILABLE,
    EgressError,
)
from app.egress.jobs import EgressDeps, run_aia_fetch, run_request

AUTH_QUEUE = "crx:auth"
JOB_NAME = "egress_request"
# General queue (arq's default queue name).
AIA_JOB_NAME = "aia_fetch"
# Longer than the job's own limit (app.egress.aia.JOB_SECONDS), so a running job can finish.
AIA_WAIT_SECONDS = 35.0


class EgressClient(Protocol):
    async def call(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    async def fetch_aia(self, version_id: uuid.UUID) -> dict[str, Any]: ...

    async def close(self) -> None: ...


class ArqEgressClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._pool: ArqRedis | None = None
        self._lock = asyncio.Lock()

    async def _redis(self) -> ArqRedis:
        async with self._lock:
            if self._pool is None:
                from app.worker import redis_settings

                self._pool = await create_pool(redis_settings(self._settings))
            return self._pool

    async def _run(
        self,
        job_name: str,
        payload: dict[str, Any],
        *,
        queue: str | None,
        wait: float,
        unavailable: str,
        timed_out: str,
    ) -> dict[str, Any]:
        options: dict[str, Any] = {"_expires": math.ceil(wait) + 5}
        if queue is not None:
            options["_queue_name"] = queue
        try:
            redis = await self._redis()
            job: Job | None = await redis.enqueue_job(job_name, payload, **options)
        except (OSError, ConnectionError):
            raise EgressError(unavailable) from None
        if job is None:
            raise EgressError(unavailable)
        try:
            result: dict[str, Any] = await job.result(timeout=wait, poll_delay=0.1)
        except TimeoutError:
            raise EgressError(timed_out) from None
        except EgressError:
            raise
        except (OSError, ConnectionError):
            raise EgressError(unavailable) from None
        return result

    async def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._run(
            JOB_NAME,
            payload,
            queue=AUTH_QUEUE,
            wait=self._settings.egress_wait_seconds,
            unavailable=EGRESS_UNAVAILABLE,
            timed_out=EGRESS_TIMEOUT,
        )

    async def fetch_aia(self, version_id: uuid.UUID) -> dict[str, Any]:
        return await self._run(
            AIA_JOB_NAME,
            {"version_id": str(version_id)},
            queue=None,
            wait=AIA_WAIT_SECONDS,
            unavailable=AIA_UNAVAILABLE,
            timed_out=AIA_WAIT_TIMEOUT,
        )

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()
            self._pool = None


class InlineEgressClient:
    """Runs the worker handlers in-process (tests; respx mocks the HTTP side). ``deps`` is set
    once the app (and its sessionmaker) exists."""

    def __init__(self, deps: EgressDeps | None = None) -> None:
        self.deps = deps
        self.calls: list[dict[str, Any]] = []
        self.aia_calls: list[dict[str, Any]] = []

    async def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.deps is None:
            raise EgressError(EGRESS_UNAVAILABLE)
        self.calls.append(payload)
        return await run_request(self.deps, payload)

    async def fetch_aia(self, version_id: uuid.UUID) -> dict[str, Any]:
        if self.deps is None:
            raise EgressError(AIA_UNAVAILABLE)
        payload = {"version_id": str(version_id)}
        self.aia_calls.append(payload)
        return await run_aia_fetch(self.deps, payload)

    async def close(self) -> None:
        return None
