"""Alert investigation, assignment, evidence, and status endpoints."""

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.core.dependencies import get_database, require_permission
from backend.app.schemas.domain import AssignmentUpdate, StatusUpdate
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])
_STATUSES = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
_SEVERITIES = {"low", "medium", "high", "critical"}


def _public(document: dict[str, Any]) -> dict[str, Any]:
    document["alert_id"] = document.pop("_id")
    return document


@router.get("")
async def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    hostname: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """List and filter alerts with bounded pagination."""

    filters: dict[str, Any] = {}
    if status in _STATUSES:
        filters["status"] = status
    if severity in _SEVERITIES:
        filters["severity"] = severity
    if hostname:
        filters["asset"] = hostname[:255]
    total = await database.alerts.count_documents(filters)
    items = await database.alerts.find(filters).sort("timestamp", -1).skip((page - 1) * page_size).limit(page_size).to_list(length=page_size)
    return {"items": [_public(item) for item in items], "page": page, "page_size": page_size, "total": total}


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("alerts:read")),
) -> dict[str, Any]:
    """Return alert details together with linked event evidence."""

    alert = await database.alerts.find_one({"_id": alert_id})
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    events = await database.events.find(
        {"_id": {"$in": alert.get("related_event_ids", [])}}
    ).sort("timestamp", 1).to_list(length=500)
    alert["events"] = [{**event, "event_id": event.pop("_id")} for event in events]
    return _public(alert)


@router.patch("/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    payload: StatusUpdate,
    user: dict[str, Any] = Depends(require_permission("alerts:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Move an alert through the analyst review workflow."""

    if payload.status not in _STATUSES:
        raise HTTPException(status_code=422, detail=f"Status must be one of: {', '.join(sorted(_STATUSES))}")
    now = datetime.now(timezone.utc)
    result = await database.alerts.update_one(
        {"_id": alert_id},
        {
            "$set": {"status": payload.status, "updated_at": now},
            "$push": {"history": {"action": "status_changed", "status": payload.status, "at": now, "by": user["username"]}},
        },
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Alert not found")
    await write_audit(database, user["username"], "alert_status_changed", "alert", alert_id, {"status": payload.status})
    return _public(await database.alerts.find_one({"_id": alert_id}))


@router.patch("/{alert_id}/assignment")
async def assign_alert(
    alert_id: str,
    payload: AssignmentUpdate,
    user: dict[str, Any] = Depends(require_permission("alerts:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Assign or unassign an alert and record the action."""

    now = datetime.now(timezone.utc)
    result = await database.alerts.update_one(
        {"_id": alert_id},
        {
            "$set": {"assigned_analyst": payload.assigned_analyst, "updated_at": now},
            "$push": {"history": {"action": "assigned", "assignee": payload.assigned_analyst, "at": now, "by": user["username"]}},
        },
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Alert not found")
    await write_audit(database, user["username"], "alert_assigned", "alert", alert_id, {"assignee": payload.assigned_analyst or "unassigned"})
    return _public(await database.alerts.find_one({"_id": alert_id}))
