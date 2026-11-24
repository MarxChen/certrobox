"""Scheduler process (exactly one instance). Enqueues periodic work for the worker.

Run with: ``python -m app.scheduler``
"""

import asyncio
import logging
import signal

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app.core.config import get_settings

logger = logging.getLogger(__name__)


async def heartbeat() -> None:
    """Placeholder job; real jobs (expiry scan, drift scan, trust store refresh) come later."""
    logger.info("scheduler heartbeat")


async def run() -> None:
    scheduler = AsyncIOScheduler(timezone="UTC")
    scheduler.add_job(heartbeat, "interval", minutes=5, id="heartbeat")
    scheduler.start()
    logger.info("scheduler started")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()

    scheduler.shutdown(wait=False)
    logger.info("scheduler stopped")


def main() -> None:
    logging.basicConfig(level=get_settings().log_level)
    asyncio.run(run())


if __name__ == "__main__":
    main()
