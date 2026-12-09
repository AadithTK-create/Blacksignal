"""Lease-based background processing for durably accepted events."""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from typing import Any
from uuid import uuid4

from pymongo import ReturnDocument
from pymongo.errors import PyMongoError

from backend.app.core.tenancy import TenantScopedDatabase
from backend.app.detections.engine import evaluate_event

logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 5
LEASE_SECONDS = 120
HEARTBEAT_SECONDS = 10


async def _claim(database: Any) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc)
    lease_id = str(uuid4())
    return await database.events.find_one_and_update(
        {
            "processing_attempts": {"$lt": MAX_ATTEMPTS},
            "$or": [
                {"processing_status": "pending", "next_attempt_at": {"$lte": now}},
                {"processing_status": "processing", "lease_expires_at": {"$lte": now}},
            ]
        },
        {
            "$set": {
                "processing_status": "processing",
                "lease_id": lease_id,
                "lease_expires_at": now + timedelta(seconds=LEASE_SECONDS),
                "processing_started_at": now,
            },
            "$inc": {"processing_attempts": 1},
        },
        sort=[("ingested_at", 1)],
        return_document=ReturnDocument.AFTER,
    )


async def _dead_letter_exhausted_leases(database: Any) -> int:
    """Move expired/crash-looped jobs at the retry ceiling to dead letter."""
    now = datetime.now(timezone.utc)
    result = await database.events.update_many(
        {
            "processing_attempts": {"$gte": MAX_ATTEMPTS},
            "$or": [
                {"processing_status": "processing", "lease_expires_at": {"$lte": now}},
                {"processing_status": "pending", "next_attempt_at": {"$lte": now}},
            ],
        },
        {
            "$set": {
                "processing_status": "dead_letter",
                "processing_error": "RetryLimitExceeded",
                "last_attempt_at": now,
            },
            "$unset": {"lease_id": "", "lease_expires_at": ""},
        },
    )
    if result.modified_count:
        logger.error("Event worker moved exhausted events to dead letter count=%s", result.modified_count)
    return result.modified_count


async def _process(database: Any, event: dict[str, Any]) -> None:
    tenant_id = event.get("tenant_id")
    lease_id = event.get("lease_id")
    if not tenant_id or not lease_id:
        raise ValueError("Queued event is missing its tenant or lease")
    scoped = TenantScopedDatabase(database, tenant_id)
    await evaluate_event(scoped, event)
    await scoped.assets.update_one(
        {"hostname": event["hostname"]},
        {"$set": {"last_seen": event["timestamp"], "monitoring_status": "active"}},
    )
    await scoped.collectors.update_one(
        {"hostname": event["hostname"], "source": event["source"]},
        {
            "$set": {
                "hostname": event["hostname"],
                "source": event["source"],
                "last_seen": datetime.now(timezone.utc),
                "status": "healthy",
            },
            "$inc": {"events_received": 1},
            "$setOnInsert": {"_id": f"{tenant_id}:{event['hostname']}:{event['source']}"},
        },
        upsert=True,
    )
    await database.events.update_one(
        {"_id": event["_id"], "tenant_id": tenant_id, "lease_id": lease_id},
        {
            "$set": {"processing_status": "complete", "processed_at": datetime.now(timezone.utc)},
            "$unset": {"lease_id": "", "lease_expires_at": "", "processing_error": ""},
        },
    )


async def _process_with_lease(database: Any, event: dict[str, Any]) -> None:
    """Renew a worker's lease during slow detection so another replica cannot steal it."""
    processing = asyncio.create_task(_process(database, event))
    try:
        while True:
            done, _ = await asyncio.wait({processing}, timeout=LEASE_SECONDS / 3)
            if processing in done:
                await processing
                return
            renewed = await database.events.update_one(
                {
                    "_id": event["_id"],
                    "tenant_id": event["tenant_id"],
                    "lease_id": event["lease_id"],
                    "processing_status": "processing",
                },
                {"$set": {"lease_expires_at": datetime.now(timezone.utc) + timedelta(seconds=LEASE_SECONDS)}},
            )
            if renewed.matched_count != 1:
                raise RuntimeError("Event processing lease was lost")
    except asyncio.CancelledError:
        processing.cancel()
        await asyncio.gather(processing, return_exceptions=True)
        raise
    except Exception:
        processing.cancel()
        await asyncio.gather(processing, return_exceptions=True)
        raise


async def _worker_heartbeat(database: Any) -> None:
    """Publish a low-detail process heartbeat for dependency readiness checks."""
    while True:
        try:
            await database.service_status.update_one(
                {"_id": "event-worker"},
                {"$set": {"status": "ok", "last_seen": datetime.now(timezone.utc)}},
                upsert=True,
            )
        except PyMongoError as exc:
            logger.error("Event worker heartbeat failed (%s)", type(exc).__name__)
        await asyncio.sleep(HEARTBEAT_SECONDS)


async def run_event_worker(database: Any, *, poll_seconds: float = 0.5) -> None:
    """Claim persisted work across organizations; Mongo leases coordinate replicas."""
    heartbeat = asyncio.create_task(_worker_heartbeat(database), name="blacksignal-worker-heartbeat")
    try:
        while True:
            try:
                await _dead_letter_exhausted_leases(database)
                event = await _claim(database)
                if event is None:
                    await asyncio.sleep(poll_seconds)
                    continue
                try:
                    await _process_with_lease(database, event)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    attempts = int(event.get("processing_attempts", 1))
                    now = datetime.now(timezone.utc)
                    dead = attempts >= MAX_ATTEMPTS
                    delay = min(300, 2 ** min(attempts, 8))
                    await database.events.update_one(
                        {"_id": event["_id"], "tenant_id": event["tenant_id"], "lease_id": event["lease_id"]},
                        {
                            "$set": {
                                "processing_status": "dead_letter" if dead else "pending",
                                "processing_error": type(exc).__name__,
                                "next_attempt_at": now + timedelta(seconds=delay),
                                "last_attempt_at": now,
                            },
                            "$unset": {"lease_id": "", "lease_expires_at": ""},
                        },
                    )
                    logger.error(
                        "Event processing failed tenant=%s event=%s attempt=%s error_type=%s dead_letter=%s",
                        event.get("tenant_id"), event.get("_id"), attempts, type(exc).__name__, dead,
                    )
            except asyncio.CancelledError:
                raise
            except PyMongoError as exc:
                logger.error("Event worker database operation failed (%s)", type(exc).__name__)
                await asyncio.sleep(min(5, poll_seconds * 4))
            except Exception as exc:
                logger.error("Event worker cycle failed (%s)", type(exc).__name__)
                await asyncio.sleep(min(5, poll_seconds * 4))
    finally:
        heartbeat.cancel()
        try:
            await heartbeat
        except asyncio.CancelledError:
            pass

