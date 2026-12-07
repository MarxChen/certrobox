"""arq worker. In all-in-one mode (A) the crx-agent runs inside this process.

Two arq workers run in this one process, each with its own queue and concurrency:

- the general queue (pushes, probes, scans, notifications, AIA downloads for chain completion,
  trust store updates), ``CRX_WORKER_MAX_JOBS``;
- ``crx:auth``, outbound requests for logins (``app.egress``), ``CRX_AUTH_WORKER_MAX_JOBS``.

A busy push queue can therefore never delay a login. Run with: ``python -m app.worker``
"""

import asyncio
import contextlib
import logging
import signal
from typing import Any

from arq.connections import RedisSettings
from arq.worker import Worker, func
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import Settings, get_settings
from app.egress import aia, inspection
from app.egress.client import (
    AIA_JOB_NAME,
    AIA_WAIT_SECONDS,
    AUTH_QUEUE,
    INSPECT_JOB_NAME,
    JOB_NAME,
    PROBE_JOB_NAME,
    PROBE_WAIT_SECONDS,
    TRUSTSTORE_JOB_NAME,
)
from app.egress.jobs import EgressDeps, run_aia_fetch, run_probe, run_request
from app.probe import tls as probe_tls
from app.truststore import refresh as truststore_refresh
from app.vault import Vault

logger = logging.getLogger(__name__)

AUTH_JOB_TIMEOUT_SECONDS = 30
# Login jobs carry authorization codes and return ID tokens: keep results only briefly.
AUTH_KEEP_RESULT_SECONDS = 30
# Chain completion (M2 WP-5): the job limits itself to aia.JOB_SECONDS; arq stops it a little
# later at most. The API waits AIA_WAIT_SECONDS, so the result is not needed for long after.
AIA_JOB_TIMEOUT_SECONDS = aia.JOB_SECONDS + 5
AIA_KEEP_RESULT_SECONDS = AIA_WAIT_SECONDS + 25
# Trust store updates (M3 WP-1): nobody waits for the result; the job records it itself.
TRUSTSTORE_JOB_TIMEOUT_SECONDS = truststore_refresh.JOB_SECONDS + 30
TRUSTSTORE_KEEP_RESULT_SECONDS = 600
# TLS probes (M3 WP-2): the probe keeps its own deadline; the API waits PROBE_WAIT_SECONDS.
PROBE_JOB_TIMEOUT_SECONDS = probe_tls.DEADLINE_SECONDS + 5
PROBE_KEEP_RESULT_SECONDS = PROBE_WAIT_SECONDS + 25
# Inspections (M3 WP-4a): the job keeps its own deadline and stores the result in the database;
# nobody reads the arq result.
INSPECT_JOB_TIMEOUT_SECONDS = inspection.DEADLINE_SECONDS + 5
INSPECT_KEEP_RESULT_SECONDS = 60


def redis_settings(settings: Settings | None = None) -> RedisSettings:
    s = settings or get_settings()
    return RedisSettings(host=s.valkey_host, port=s.valkey_port, database=s.valkey_db)


async def ping(ctx: dict[str, Any]) -> str:
    """Placeholder task proving the queue round-trip works."""
    return "pong"


async def egress_request(ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Job ``JOB_NAME`` on ``AUTH_QUEUE`` (arq names jobs after the function)."""
    deps: EgressDeps = ctx["egress_deps"]
    return await run_request(deps, payload)


async def aia_fetch(ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Job ``AIA_JOB_NAME`` on the general queue: chain completion (M2 WP-5)."""
    deps: EgressDeps = ctx["egress_deps"]
    return await run_aia_fetch(deps, payload)


async def truststore_refresh_job(ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Job ``TRUSTSTORE_JOB_NAME`` on the general queue (M3 WP-1)."""
    deps: EgressDeps = ctx["egress_deps"]
    return await truststore_refresh.run_truststore_refresh(deps, payload)


async def probe_job(ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Job ``PROBE_JOB_NAME`` on the general queue (M3 WP-2)."""
    deps: EgressDeps = ctx["egress_deps"]
    return await run_probe(deps, payload)


async def inspect_job(ctx: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Job ``INSPECT_JOB_NAME`` on the general queue: complete one probe_result row (M3 WP-4a)."""
    deps: EgressDeps = ctx["egress_deps"]
    return await inspection.run_stored(deps, payload)


class _HideLoginJobs(logging.Filter):
    """arq logs each job's arguments; login jobs carry authorization codes."""

    def filter(self, record: logging.LogRecord) -> bool:
        return JOB_NAME not in record.getMessage()


def build_workers(settings: Settings, deps: EgressDeps) -> tuple[Worker, Worker]:
    redis = redis_settings(settings)
    general = Worker(
        functions=[
            ping,
            func(
                aia_fetch,
                name=AIA_JOB_NAME,
                timeout=AIA_JOB_TIMEOUT_SECONDS,
                keep_result=AIA_KEEP_RESULT_SECONDS,
                max_tries=1,
            ),
            func(
                truststore_refresh_job,
                name=TRUSTSTORE_JOB_NAME,
                timeout=TRUSTSTORE_JOB_TIMEOUT_SECONDS,
                keep_result=TRUSTSTORE_KEEP_RESULT_SECONDS,
                max_tries=1,
            ),
            func(
                probe_job,
                name=PROBE_JOB_NAME,
                timeout=PROBE_JOB_TIMEOUT_SECONDS,
                keep_result=PROBE_KEEP_RESULT_SECONDS,
                max_tries=1,
            ),
            func(
                inspect_job,
                name=INSPECT_JOB_NAME,
                timeout=INSPECT_JOB_TIMEOUT_SECONDS,
                keep_result=INSPECT_KEEP_RESULT_SECONDS,
                max_tries=1,
            ),
        ],
        redis_settings=redis,
        max_jobs=settings.worker_max_jobs,
        handle_signals=False,
        ctx={"egress_deps": deps},
    )
    auth = Worker(
        functions=[egress_request],
        queue_name=AUTH_QUEUE,
        redis_settings=redis,
        max_jobs=settings.auth_worker_max_jobs,
        job_timeout=AUTH_JOB_TIMEOUT_SECONDS,
        keep_result=AUTH_KEEP_RESULT_SECONDS,
        max_tries=1,
        retry_jobs=False,
        log_results=False,
        handle_signals=False,
        ctx={"egress_deps": deps},
    )
    return general, auth


async def main() -> None:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level)
    logging.getLogger("arq.worker").addFilter(_HideLoginJobs())
    vault = Vault.from_file(settings.master_key_file) if settings.master_key_file else None
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    deps = EgressDeps(async_sessionmaker(engine, expire_on_commit=False), vault, settings)
    workers = build_workers(settings, deps)
    loop = asyncio.get_running_loop()
    runner = asyncio.gather(*(w.async_run() for w in workers))
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, runner.cancel)
    logger.info("worker started (general + %s queues)", AUTH_QUEUE)
    try:
        with contextlib.suppress(asyncio.CancelledError):
            await runner
    finally:
        for worker in workers:
            await worker.close()
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
