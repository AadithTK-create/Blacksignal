"""Secure collector ingestion and searchable normalized event APIs."""

import re
import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pymongo.errors import DuplicateKeyError

from backend.app.core.dependencies import get_database, get_raw_database, require_permission
from backend.app.core.rate_limit import allow_attempt
from backend.app.core.tenancy import get_collector_tenant_id
from backend.app.core.tenancy import tenant_record_id
from backend.app.schemas.domain import EventBatch, EventIn
from backend.app.services.audit import write_audit
from backend.app.core.config import get_settings

router = APIRouter(prefix="/api/v1/events", tags=["events"])


def _public_event(document: dict[str, Any]) -> dict[str, Any]:
    document["event_id"] = document.pop("_id")
    return document


async def _ingest(
    events: list[EventIn],
    request: Request,
    database: Any,
) -> dict[str, Any]:
    accepted = 0
    unique_events: dict[str, EventIn] = {}
    for event in events:
        unique_events.setdefault(event.event_id, event)
    existing_ids = {
        row["source_event_id"]
        for row in await database.events.find(
            {"source_event_id": {"$in": list(unique_events)}}, {"source_event_id": 1}
        ).to_list(length=len(unique_events))
    }
    candidates = [
        event for source_id, event in unique_events.items() if source_id not in existing_ids
    ]
    duplicates = len(events) - len(candidates)
    queued = await database.events.count_documents(
        {"processing_status": {"$in": ["pending", "processing"]}}
    )
    settings = get_settings()
    if queued + len(candidates) > settings.max_pending_events_per_tenant:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Event queue is at capacity; retry this batch later",
            headers={"Retry-After": "30"},
        )
    now = datetime.now(timezone.utc)
    for payload in candidates:
        document = payload.model_dump()
        source_event_id = document.pop("event_id")
        document["source_event_id"] = source_event_id
        document["_id"] = tenant_record_id(database.tenant_id, source_event_id)
        document["ingested_at"] = now
        document["normalized"] = True
        document["processing_status"] = "pending"
        document["processing_attempts"] = 0
        document["next_attempt_at"] = now
        try:
            await database.events.insert_one(document)
        except DuplicateKeyError:
            duplicates += 1
            continue
        accepted += 1
    await write_audit(
        database,
        "collector",
        "events_ingested",
        "event_batch",
        metadata={
            "accepted": accepted,
            "duplicates": duplicates,
            "source_ip": request.client.host if request.client else "unknown",
        },
    )
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "queued": accepted,
        "processing": "asynchronous",
    }


async def _require_collector_key(
    request: Request,
    database: Any = Depends(get_database),
    raw_database: Any = Depends(get_raw_database),
) -> None:
    """Require an active key scoped to the same organization as the request database."""

    collector_key = request.headers.get("X-Collector-Key")
    if not collector_key:
        raise HTTPException(status_code=401, detail="Invalid collector credentials")
    submitted_hash = hashlib.sha256(collector_key.encode()).hexdigest()
    resolved_hash = getattr(request.state, "collector_key_hash", None)
    if resolved_hash and secrets.compare_digest(resolved_hash, submitted_hash):
        collector_tenant_id = request.state.collector_tenant_id
    else:
        collector_tenant_id = await get_collector_tenant_id(raw_database, collector_key)
    if collector_tenant_id != getattr(request.state, "tenant_id", None):
        raise HTTPException(status_code=401, detail="Invalid collector credentials")
    source_ip = request.client.host if request.client else "unknown"
    if not await allow_attempt(database, f"collector:{source_ip}", limit=120, window_seconds=60):
        raise HTTPException(status_code=429, detail="Collector ingestion rate limit exceeded")


@router.post("/ingest", status_code=status.HTTP_202_ACCEPTED)
async def ingest_one(
    payload: EventIn,
    request: Request,
    database: Any = Depends(get_database),
    _: None = Depends(_require_collector_key),
) -> dict[str, Any]:
    """Accept one validated event from a configured authorized collector."""

    return await _ingest([payload], request, database)


@router.post("/ingest/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(
    payload: EventBatch,
    request: Request,
    database: Any = Depends(get_database),
    _: None = Depends(_require_collector_key),
) -> dict[str, Any]:
    """Accept a bounded batch of validated collector events."""

    return await _ingest(payload.events, request, database)


@router.get("")
async def list_events(
    hostname: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    source: str | None = None,
    severity: str | None = None,
    processing_status: Literal["pending", "processing", "complete", "dead_letter"] | None = None,
    search: str | None = Query(default=None, max_length=120),
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    """Search normalized events with bounded pagination and safe literal search."""

    filters: dict[str, Any] = {}
    for field, value in (
        ("hostname", hostname),
        ("username", username),
        ("event_type", event_type),
        ("source", source),
        ("severity", severity),
        ("processing_status", processing_status),
    ):
        if value:
            filters[field] = value[:256]
    if start or end:
        range_filter: dict[str, datetime] = {}
        if start:
            range_filter["$gte"] = start.replace(tzinfo=timezone.utc) if start.tzinfo is None else start.astimezone(timezone.utc)
        if end:
            range_filter["$lte"] = end.replace(tzinfo=timezone.utc) if end.tzinfo is None else end.astimezone(timezone.utc)
        filters["timestamp"] = range_filter
    if search:
        literal = re.escape(search.strip())
        filters["$or"] = [
            {"hostname": {"$regex": literal, "$options": "i"}},
            {"username": {"$regex": literal, "$options": "i"}},
            {"event_type": {"$regex": literal, "$options": "i"}},
            {"process_name": {"$regex": literal, "$options": "i"}},
        ]
    total = await database.events.count_documents(filters)
    cursor = (
        database.events.find(
            filters,
            {
                "_id": 1,
                "schema_version": 1,
                "timestamp": 1,
                "hostname": 1,
                "host_id": 1,
                "username": 1,
                "source": 1,
                "category": 1,
                "event_type": 1,
                "source_ip": 1,
                "destination_ip": 1,
                "process_name": 1,
                "severity": 1,
                "tags": 1,
                "simulated": 1,
                "processing_status": 1,
                "processing_error": 1,
            },
        )
        .sort("timestamp", -1)
        .skip((page - 1) * page_size)
        .limit(page_size)
    )
    documents = [_public_event(item) for item in await cursor.to_list(length=page_size)]
    return {"items": documents, "page": page, "page_size": page_size, "total": total}


@router.get("/{event_id}")
async def get_event(
    event_id: str,
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    """Return one event with original and normalized evidence."""

    document = await database.events.find_one({"_id": event_id})
    if document is None:
        document = await database.events.find_one({"source_event_id": event_id})
    if document is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return _public_event(document)


@router.post("/{event_id}/retry", status_code=status.HTTP_202_ACCEPTED)
async def retry_event(
    event_id: str,
    database: Any = Depends(get_database),
    user: dict[str, Any] = Depends(require_permission("events:retry")),
) -> dict[str, Any]:
    """Requeue one dead-letter event for an administrator's controlled retry."""
    result = await database.events.update_one(
        {"$or": [{"_id": event_id}, {"source_event_id": event_id}], "processing_status": "dead_letter"},
        {
            "$set": {
                "processing_status": "pending",
                "processing_attempts": 0,
                "next_attempt_at": datetime.now(timezone.utc),
            },
            "$unset": {"lease_id": "", "lease_expires_at": "", "processing_error": ""},
        },
    )
    if not result.modified_count:
        raise HTTPException(status_code=404, detail="Dead-letter event not found")
    await write_audit(database, user["username"], "event_requeued", "event", event_id)
    return {"event_id": event_id, "processing_status": "pending"}
