"""Scheduler process (exactly one instance). Enqueues periodic work for the worker.

Run with: ``python -m app.scheduler``

Jobs:
- ``heartbeat``: a log line every 5 minutes.
- ``truststore``: once a day, ask the worker to update every platform's trust store (M3 WP-1,
  M3-Q03 S1). The worker skips platforms checked successfully within the last six days, and
  everything when the system setting ``truststore_auto_update`` is off, so the lists are
  refreshed weekly and a new installation is filled within a day.
"""

import asyncio
import logging
import signal

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from arq import ArqRedis, create_pool
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.egress.client import TRUSTSTORE_EXPIRES_SECONDS, TRUSTSTORE_JOB_NAME
from app.models import TrustPlatform

logger = logging.getLogger(__name__)

# 19:00 UTC = 03:00 Asia/Taipei.
TRUSTSTORE_HOUR_UTC = 19


async def heartbeat() -> None:
    """Placeholder job; real jobs (expiry scan, drift scan) come later."""
    logger.info("scheduler heartbeat")


async def enqueue_truststore_updates(redis: ArqRedis) -> int:
    """Queue one scheduled update per platform; returns how many were queued."""
    queued = 0
    for platform in TrustPlatform:
        try:
            job = await redis.enqueue_job(
                TRUSTSTORE_JOB_NAME,
                {"platform": platform.value},
                _expires=TRUSTSTORE_EXPIRES_SECONDS,
            )
        except (OSError, ConnectionError, RedisError):
            logger.warning("trust store update not queued: queue unavailable")
            return queued
        if job is not None:
            queued += 1
    return queued


async def run() -> None:
    from app.worker import redis_settings

    redis = await create_pool(redis_settings(get_settings()))
    scheduler = AsyncIOScheduler(timezone="UTC")
    scheduler.add_job(heartbeat, "interval", minutes=5, id="heartbeat")
    scheduler.add_job(
        enqueue_truststore_updates,
        "cron",
        hour=TRUSTSTORE_HOUR_UTC,
        minute=0,
        args=[redis],
        id="truststore",
    )
    scheduler.start()
    logger.info("scheduler started")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()

    scheduler.shutdown(wait=False)
    await redis.aclose()
    logger.info("scheduler stopped")


def main() -> None:
    logging.basicConfig(level=get_settings().log_level)
    asyncio.run(run())


if __name__ == "__main__":
    main()
