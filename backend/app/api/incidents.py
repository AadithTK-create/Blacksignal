"""Incident investigation, timeline, notes, and resolution endpoints."""

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.core.dependencies import get_database, require_permission
from backend.app.schemas.domain import AssignmentUpdate, IncidentStatusUpdate, NoteIn
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


def _public(document: dict[str, Any]) -> dict[str, Any]:
    document["incident_id"] = document.pop("_id")
    return document


@router.get("")
async def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    """List incidents with optional workflow and severity filters."""

    filters: dict[str, Any] = {}
    if status in {"open", "investigating", "contained", "resolved", "closed"}:
        filters["status"] = status
    if severity in {"low", "medium", "high", "critical"}:
        filters["severity"] = severity
    total = await database.incidents.count_documents(filters)
    items = await database.incidents.find(filters).sort("updated_at", -1).skip((page - 1) * page_size).limit(page_size).to_list(length=page_size)
    return {"items": [_public(item) for item in items], "page": page, "page_size": page_size, "total": total}


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    """Return incident timeline, notes, affected entities, and related alerts."""

    incident = await database.incidents.find_one({"_id": incident_id})
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = await database.alerts.find(
        {"_id": {"$in": incident.get("related_alert_ids", [])}}
    ).sort("timestamp", 1).to_list(length=500)
    incident["alerts"] = [{**item, "alert_id": item.pop("_id")} for item in alerts]
    return _public(incident)


@router.patch("/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    user: dict[str, Any] = Depends(require_permission("incidents:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Update investigation state and capture resolution details when supplied."""

    if payload.status in {"resolved", "closed"} and not (payload.resolution or payload.closure_reason):
        raise HTTPException(status_code=422, detail="A resolution or closure reason is required")
    now = datetime.now(timezone.utc)
    values: dict[str, Any] = {"status": payload.status, "updated_at": now}
    if payload.resolution is not None:
        values["resolution"] = payload.resolution
    if payload.closure_reason is not None:
        values["closure_reason"] = payload.closure_reason
    result = await database.incidents.update_one(
        {"_id": incident_id},
        {
            "$set": values,
            "$push": {
                "timeline": {
                    "id": str(uuid4()),
                    "type": "status_changed",
                    "timestamp": now,
                    "summary": f"Incident status changed to {payload.status}",
                    "analyst": user["username"],
                }
            },
        },
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Incident not found")
    await write_audit(database, user["username"], "incident_status_changed", "incident", incident_id, {"status": payload.status})
    return _public(await database.incidents.find_one({"_id": incident_id}))


@router.patch("/{incident_id}/assignment")
async def assign_incident(
    incident_id: str,
    payload: AssignmentUpdate,
    user: dict[str, Any] = Depends(require_permission("incidents:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Assign an incident to an analyst or clear its assignment."""

    now = datetime.now(timezone.utc)
    result = await database.incidents.update_one(
        {"_id": incident_id},
        {
            "$set": {"assigned_analyst": payload.assigned_analyst, "updated_at": now},
            "$push": {
                "timeline": {
                    "id": str(uuid4()),
                    "type": "assignment_changed",
                    "timestamp": now,
                    "summary": f"Assigned to {payload.assigned_analyst or 'nobody'}",
                    "analyst": user["username"],
                }
            },
        },
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Incident not found")
    await write_audit(database, user["username"], "incident_assigned", "incident", incident_id, {"assignee": payload.assigned_analyst or "unassigned"})
    return _public(await database.incidents.find_one({"_id": incident_id}))


@router.post("/{incident_id}/notes", status_code=201)
async def add_investigation_note(
    incident_id: str,
    payload: NoteIn,
    user: dict[str, Any] = Depends(require_permission("incidents:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Append an analyst note and matching timeline entry."""

    now = datetime.now(timezone.utc)
    note = {"id": str(uuid4()), "content": payload.content, "author": user["username"], "timestamp": now}
    result = await database.incidents.update_one(
        {"_id": incident_id},
        {
            "$set": {"updated_at": now},
            "$push": {
                "investigation_notes": note,
                "timeline": {
                    "id": note["id"],
                    "type": "analyst_note",
                    "timestamp": now,
                    "summary": payload.content[:200],
                    "analyst": user["username"],
                },
            },
        },
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Incident not found")
    await write_audit(database, user["username"], "incident_note_added", "incident", incident_id)
    return note
