"""API side of outbound requests: hand them to the worker's login queue and wait.

``AUTH_QUEUE`` is served by its own arq worker with its own concurrency, so logins never wait
behind pushes or scans. Jobs expire shortly after the API stops waiting, so a backlog never
runs stale logins.
"""

import asyncio
import math
from typing import Any, Protocol

from arq import ArqRedis, create_pool
from arq.jobs import Job

from app.core.config import Settings
from app.egress.errors import EGRESS_TIMEOUT, EGRESS_UNAVAILABLE, EgressError
from app.egress.jobs import EgressDeps, run_request

AUTH_QUEUE = "crx:auth"
JOB_NAME = "egress_request"


class EgressClient(Protocol):
    async def call(self, payload: dict[str, Any]) -> dict[str, Any]: ...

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

    async def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        wait = self._settings.egress_wait_seconds
        try:
            redis = await self._redis()
            job: Job | None = await redis.enqueue_job(
                JOB_NAME,
                payload,
                _queue_name=AUTH_QUEUE,
                _expires=math.ceil(wait) + 5,
            )
        except (OSError, ConnectionError):
            raise EgressError(EGRESS_UNAVAILABLE) from None
        if job is None:
            raise EgressError(EGRESS_UNAVAILABLE)
        try:
            result: dict[str, Any] = await job.result(timeout=wait, poll_delay=0.1)
        except TimeoutError:
            raise EgressError(EGRESS_TIMEOUT) from None
        except EgressError:
            raise
        except (OSError, ConnectionError):
            raise EgressError(EGRESS_UNAVAILABLE) from None
        return result

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()
            self._pool = None


class InlineEgressClient:
    """Runs the worker handler in-process (tests; respx mocks the HTTP side). ``deps`` is set
    once the app (and its sessionmaker) exists."""

    def __init__(self, deps: EgressDeps | None = None) -> None:
        self.deps = deps
        self.calls: list[dict[str, Any]] = []

    async def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.deps is None:
            raise EgressError(EGRESS_UNAVAILABLE)
        self.calls.append(payload)
        return await run_request(self.deps, payload)

    async def close(self) -> None:
        return None
