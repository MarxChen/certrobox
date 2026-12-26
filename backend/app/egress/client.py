"""API side of outbound requests: hand them to the worker and wait.

Login requests go to ``AUTH_QUEUE``, served by its own arq worker with its own concurrency, so
logins never wait behind pushes or scans. Chain completion (M2 WP-5), trust store updates
(M3 WP-1), TLS probes (M3 WP-2) and inspections (M3 WP-4a) go to the general queue.
Jobs expire shortly after the API stops waiting (or, for jobs nobody waits for, after their
result stops mattering), so a backlog never runs stale requests.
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
from app.push import binding_check, pins
from app.push import inventory as push_inventory
from app.push import queue as push_queue
from app.push.run import PushDeps, run_push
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
# Inspections (M3 WP-3b / WP-4a), general queue, fire and forget: the worker stores the result
# in the probe_result row the API created. A job no worker started before the row reads as lost
# (app.services.inspections.LOST_AFTER) is dropped.
INSPECT_JOB_NAME = "inspect_run"
INSPECT_EXPIRES_SECONDS = 600
# Reading a target's management certificate for pinning (M4 WP-5a), general queue.
PINS_JOB_NAME = "target_pins_fetch"
PINS_WAIT_SECONDS = pins.DEADLINE_SECONDS + 10
# "SSL Check now" for one binding (M4 WP-4c), general queue.
BINDING_CHECK_JOB_NAME = "binding_check"
BINDING_CHECK_WAIT_SECONDS = binding_check.DEADLINE_SECONDS + 10
# Reading what a target offers (M5 WP-2b), general queue.
INVENTORY_JOB_NAME = "target_inventory_read"
INVENTORY_WAIT_SECONDS = push_inventory.WAIT_SECONDS


def _check_payload(binding_id: uuid.UUID, server: str | None) -> dict[str, Any]:
    payload = {"binding_id": str(binding_id)}
    return payload if server is None else {**payload, "server": server}


class EgressClient(Protocol):
    async def call(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    async def fetch_aia(self, version_id: uuid.UUID) -> dict[str, Any]: ...

    async def probe(self, target: str) -> dict[str, Any]: ...

    async def enqueue_inspection(self, result_id: uuid.UUID, trace_id: str) -> None: ...

    async def enqueue_truststore_refresh(
        self, platform: TrustPlatform, requested_by: uuid.UUID, trace_id: str
    ) -> None: ...

    async def enqueue_push(self, job_id: uuid.UUID, trace_id: str | None) -> None: ...

    async def fetch_pins(self, target_id: uuid.UUID) -> dict[str, Any]: ...

    async def check_binding(
        self, binding_id: uuid.UUID, server: str | None = None
    ) -> dict[str, Any]: ...

    async def read_inventory(
        self, target_id: uuid.UUID, trace_id: str | None
    ) -> dict[str, Any]: ...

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

    async def enqueue_inspection(self, result_id: uuid.UUID, trace_id: str) -> None:
        """Queue the completion of one ``probe_result`` row and return at once. One job per
        row (a second enqueue of the same row is ignored); a job no worker started before the
        row reads as lost is dropped."""
        payload = {"id": str(result_id), "trace_id": trace_id}
        try:
            redis = await self._redis()
            job = await redis.enqueue_job(
                INSPECT_JOB_NAME,
                payload,
                _job_id=f"inspect:{result_id}",
                _expires=INSPECT_EXPIRES_SECONDS,
            )
        except _QUEUE_ERRORS:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE) from None
        if job is None:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)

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

    async def enqueue_push(self, job_id: uuid.UUID, trace_id: str | None) -> None:
        """Queue one ``push_job`` row (M4 WP-2b): only its id and the trace id."""
        try:
            queued = await push_queue.enqueue_push(await self._redis(), job_id, trace_id)
        except _QUEUE_ERRORS:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE) from None
        if not queued:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)

    async def fetch_pins(self, target_id: uuid.UUID) -> dict[str, Any]:
        """Read what a target's management API presents, in the worker (``PinsFetchResult``)."""
        return await self._run(
            PINS_JOB_NAME,
            {"target_id": str(target_id)},
            queue=None,
            wait=PINS_WAIT_SECONDS,
            unavailable=AIA_UNAVAILABLE,
            timed_out=AIA_WAIT_TIMEOUT,
        )

    async def check_binding(
        self, binding_id: uuid.UUID, server: str | None = None
    ) -> dict[str, Any]:
        """One SSL Check of a binding, or of one server of it (M5 WP-4m), in the worker
        (``BindingCheckResult``)."""
        return await self._run(
            BINDING_CHECK_JOB_NAME,
            _check_payload(binding_id, server),
            queue=None,
            wait=BINDING_CHECK_WAIT_SECONDS,
            unavailable=AIA_UNAVAILABLE,
            timed_out=AIA_WAIT_TIMEOUT,
        )

    async def read_inventory(self, target_id: uuid.UUID, trace_id: str | None) -> dict[str, Any]:
        """What a target offers, read by the agent in the worker (``InventoryReadResult``)."""
        return await self._run(
            INVENTORY_JOB_NAME,
            {"target_id": str(target_id), "trace_id": trace_id},
            queue=None,
            wait=INVENTORY_WAIT_SECONDS,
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
        self.truststore_calls: list[dict[str, Any]] = []
        self.probe_calls: list[dict[str, Any]] = []
        self.inspect_calls: list[dict[str, Any]] = []
        # Tests set this to simulate a queue that cannot be reached.
        self.queue_down = False
        # Tests turn this off to keep inspections queued.
        self.run_inspections = True
        # Push jobs (M4 WP-2b): run at once when ``push_deps`` is set and ``run_pushes`` is on.
        self.push_deps: PushDeps | None = None
        self.run_pushes = True
        self.push_calls: list[dict[str, Any]] = []
        self.pins_calls: list[dict[str, Any]] = []
        self.check_calls: list[dict[str, Any]] = []
        self.inventory_calls: list[dict[str, Any]] = []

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

    async def enqueue_inspection(self, result_id: uuid.UUID, trace_id: str) -> None:
        """Runs the job at once unless ``run_inspections`` is off (the row then stays
        queued, as with a busy worker)."""
        if self.deps is None or self.queue_down:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)
        payload = {"id": str(result_id), "trace_id": trace_id}
        self.inspect_calls.append(payload)
        if self.run_inspections:
            await inspection.run_stored(self.deps, payload)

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

    async def enqueue_push(self, job_id: uuid.UUID, trace_id: str | None) -> None:
        if self.queue_down:
            raise EgressError(EGRESS_QUEUE_UNAVAILABLE)
        payload = push_queue.push_payload(job_id, trace_id)
        self.push_calls.append(payload)
        if self.run_pushes and self.push_deps is not None:
            await run_push(self.push_deps, dict(payload))

    async def fetch_pins(self, target_id: uuid.UUID) -> dict[str, Any]:
        if self.push_deps is None or self.queue_down:
            raise EgressError(AIA_UNAVAILABLE)
        payload = {"target_id": str(target_id)}
        self.pins_calls.append(payload)
        return await pins.run_pins_fetch(self.push_deps, payload)

    async def check_binding(
        self, binding_id: uuid.UUID, server: str | None = None
    ) -> dict[str, Any]:
        if self.push_deps is None or self.queue_down:
            raise EgressError(AIA_UNAVAILABLE)
        payload = _check_payload(binding_id, server)
        self.check_calls.append(payload)
        return await binding_check.run_binding_check(self.push_deps, payload)

    async def read_inventory(self, target_id: uuid.UUID, trace_id: str | None) -> dict[str, Any]:
        if self.push_deps is None or self.queue_down:
            raise EgressError(AIA_UNAVAILABLE)
        payload = {"target_id": str(target_id), "trace_id": trace_id}
        self.inventory_calls.append(payload)
        return await push_inventory.run_inventory_read(self.push_deps, payload)

    async def close(self) -> None:
        return None
