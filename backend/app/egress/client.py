"""API side of outbound requests: hand them to the worker and wait.

Login requests go to ``AUTH_QUEUE``, served by its own arq worker with its own concurrency, so
logins never wait behind pushes or scans. Chain completion (M2 WP-5), trust store updates
(M3 WP-1), TLS probes (M3 WP-2) and inspections (M3 WP-3b) go to the general queue.
Jobs expire shortly after the API stops waiting, so a backlog never runs stale requests.
"""

import asyncio
import math
import uuid
from typing import Any, Protocol

from arq import ArqRedis, create_pool
from arq.jobs import Job
from redis.exceptions import RedisError

from app.core.config import Settings
from app.egress import inspection
from app.egress.errors import (
    AIA_UNAVAILABLE,
    AIA_WAIT_TIMEOUT,
    EGRESS_TIMEOUT,
    EGRESS_UNAVAILABLE,
    EgressError,
)
from app.egress.jobs import EgressDeps, run_aia_fetch, run_probe, run_request
from app.models import TrustPlatform
from app.truststore.refresh import run_truststore_refresh

# Valkey unreachable or failing. redis-py's ConnectionError is not the built-in one, so the
# built-in OSError / ConnectionError alone missed it and the API answered 500 (M2 carry-over).
_QUEUE_ERRORS = (OSError, ConnectionError, RedisError)

AUTH_QUEUE = "crx:auth"
JOB_NAME = "egress_request"
# General queue (arq's default queue name).
AIA_JOB_NAME = "aia_fetch"
# Longer than the job's own limit (app.egress.aia.JOB_SECONDS), so a running job can finish.
AIA_WAIT_SECONDS = 35.0
# Trust store updates (M3 WP-1), general queue, fire and forget: the API does not wait. A job
# no worker started within this time is dropped (the next request or the scheduler retries).
TRUSTSTORE_JOB_NAME = "truststore_refresh"
TRUSTSTORE_EXPIRES_SECONDS = 3600
EGRESS_QUEUE_UNAVAILABLE = AIA_UNAVAILABLE
# TLS probes (M3 WP-2), general queue. The job limits itself to tls.DEADLINE_SECONDS; the API
# waits a little longer so a running probe can finish.
PROBE_JOB_NAME = "probe_run"
PROBE_WAIT_SECONDS = 70.0
# Online inspections (M3 WP-3b), general queue: probe, AIA, judging, revocation. The job limits
# itself to inspection.DEADLINE_SECONDS; arq stops it 5 seconds later; the API waits longer.
INSPECT_JOB_NAME = "inspect_run"
INSPECT_WAIT_SECONDS = inspection.DEADLINE_SECONDS + 10


class EgressClient(Protocol):
    async def call(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    async def fetch_aia(self, version_id: uuid.UUID) -> dict[str, Any]: ...

    async def probe(self, target: str) -> dict[str, Any]: ...

    async def inspect(self, target: str, expiring_within_days: int | None) -> dict[str, Any]: ...

    async def enqueue_truststore_refresh(
        self, platform: TrustPlatform, requested_by: uuid.UUID, trace_id: str
    ) -> None: ...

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
        except _QUEUE_ERRORS:
            raise EgressError(unavailable) from None
        if job is None:
            raise EgressError(unavailable)
        try:
            result: dict[str, Any] = await job.result(timeout=wait, poll_delay=0.1)
        except TimeoutError:
            raise EgressError(timed_out) from None
        except EgressError:
            raise
        except _QUEUE_ERRORS:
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

    async def probe(self, target: str) -> dict[str, Any]:
        """Probe one target in the worker and wait for the ``ProbeResult`` payload."""
        return await self._run(
            PROBE_JOB_NAME,
            {"target": target},
            queue=None,
            wait=PROBE_WAIT_SECONDS,
            unavailable=AIA_UNAVAILABLE,
            timed_out=AIA_WAIT_TIMEOUT,
        )

    async def inspect(self, target: str, expiring_within_days: int | None) -> dict[str, Any]:
        """Inspect one target in the worker and wait for the ``InspectionReport`` payload."""
        return await self._run(
            INSPECT_JOB_NAME,
            {"target": target, "expiring_within_days": expiring_within_days},
            queue=None,
            wait=INSPECT_WAIT_SECONDS,
            unavailable=AIA_UNAVAILABLE,
            timed_out=AIA_WAIT_TIMEOUT,
        )

    async def enqueue_truststore_refresh(
        self, platform: TrustPlatform, requested_by: uuid.UUID, trace_id: str
    ) -> None:
        """Queue a trust store update and return at once; the job records its own result."""
        payload = {
            "platform": platform.value,
            "requested_by": str(requested_by),
            "trace_id": trace_id,
        }
        try:
            redis = await self._redis()
            job = await redis.enqueue_job(
                TRUSTSTORE_JOB_NAME, payload, _expires=TRUSTSTORE_EXPIRES_SECONDS
            )
        except _QUEUE_ERRORS:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE) from None
        if job is None:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)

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
        self.truststore_calls: list[dict[str, Any]] = []
        self.probe_calls: list[dict[str, Any]] = []
        self.inspect_calls: list[dict[str, Any]] = []
        # Tests set this to simulate a queue that cannot be reached.
        self.queue_down = False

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

    async def probe(self, target: str) -> dict[str, Any]:
        if self.deps is None or self.queue_down:
            raise EgressError(AIA_UNAVAILABLE)
        payload = {"target": target}
        self.probe_calls.append(payload)
        return await run_probe(self.deps, payload)

    async def inspect(self, target: str, expiring_within_days: int | None) -> dict[str, Any]:
        if self.deps is None or self.queue_down:
            raise EgressError(AIA_UNAVAILABLE)
        payload = {"target": target, "expiring_within_days": expiring_within_days}
        self.inspect_calls.append(payload)
        return await inspection.run_inspect(self.deps, payload)

    async def enqueue_truststore_refresh(
        self, platform: TrustPlatform, requested_by: uuid.UUID, trace_id: str
    ) -> None:
        """Runs the job at once (the real client only queues it)."""
        if self.deps is None or self.queue_down:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)
        payload = {
            "platform": platform.value,
            "requested_by": str(requested_by),
            "trace_id": trace_id,
        }
        self.truststore_calls.append(payload)
        await run_truststore_refresh(self.deps, payload)

    async def close(self) -> None:
        return None
