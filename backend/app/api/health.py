"""Health endpoint for BLACKSIGNAL services."""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request
from pymongo.errors import PyMongoError

from backend.app.core.database import ping_mongodb

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/health", tags=["health"])


@router.get("/live")
async def liveness() -> dict[str, object]:
    """Report that the API process can serve requests, independent of dependencies."""

    return {"status": "ok", "checks": {"api": "ok"}}


@router.get("/ready")
@router.get("")
async def readiness(request: Request) -> dict[str, object]:
    """Report whether required dependencies can serve application traffic."""

    client = getattr(request.app.state, "mongo_client", None)
    if client is None:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "degraded",
                "services": {"api": "ok", "mongodb": "unavailable"},
            },
        )

    try:
        await ping_mongodb(client)
    except PyMongoError as exc:
        # Log only the exception type so connection details cannot leak.
        logger.warning("MongoDB health check failed (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=503,
            detail={
                "status": "degraded",
                "services": {"api": "ok", "mongodb": "unavailable"},
            },
        ) from None

    services = {"api": "ok", "mongodb": "ok"}
    try:
        worker = await request.app.state.mongo_database.service_status.find_one(
            {"_id": "event-worker"}, {"last_seen": 1}
        )
    except PyMongoError as exc:
        logger.warning("Event worker health lookup failed (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=503,
            detail={
                "status": "degraded",
                "services": {"api": "ok", "mongodb": "ok", "event_worker": "unavailable"},
            },
        ) from None
    last_seen = worker.get("last_seen") if worker else None
    if not isinstance(last_seen, datetime):
        logger.warning("Event worker readiness heartbeat is stale")
        services["event_worker"] = "unavailable"
        raise HTTPException(
            status_code=503,
            detail={"status": "degraded", "services": services},
        )
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    else:
        last_seen = last_seen.astimezone(timezone.utc)
    if last_seen < datetime.now(timezone.utc) - timedelta(seconds=45):
        logger.warning("Event worker readiness heartbeat is stale")
        services["event_worker"] = "unavailable"
        raise HTTPException(
            status_code=503,
            detail={"status": "degraded", "services": services},
        )
    services["event_worker"] = "ok"
    return {"status": "ok", "services": services}
