"""arq worker. In all-in-one mode (A) the crx-agent runs inside this process.

Run with: ``arq app.worker.WorkerSettings``
"""

import logging
from typing import Any, ClassVar

from arq.connections import RedisSettings

from app.core.config import get_settings

logger = logging.getLogger(__name__)


def redis_settings() -> RedisSettings:
    s = get_settings()
    return RedisSettings(host=s.valkey_host, port=s.valkey_port, database=s.valkey_db)


async def ping(ctx: dict[str, Any]) -> str:
    """Placeholder task proving the queue round-trip works."""
    return "pong"


async def startup(ctx: dict[str, Any]) -> None:
    logger.info("worker started")


class WorkerSettings:
    functions: ClassVar[list[Any]] = [ping]
    on_startup = startup
    redis_settings = redis_settings()
