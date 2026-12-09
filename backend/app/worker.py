"""Standalone event-worker process entry point."""

import asyncio
import logging
import os

from backend.app.core.config import get_settings
from backend.app.core.database import create_mongo_client, ping_mongodb
from backend.app.core.logging_config import configure_logging
from backend.app.services.event_worker import run_event_worker


async def main() -> None:
    os.environ.setdefault("BLACKSIGNAL_SERVICE_ROLE", "worker")
    settings = get_settings()
    configure_logging(settings.log_level)
    logger = logging.getLogger(__name__)
    client = create_mongo_client()
    try:
        await ping_mongodb(client)
        logger.info("BLACKSIGNAL event worker connected")
        await run_event_worker(client[settings.mongodb_database])
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
