"""Monitored asset inventory endpoints."""

import re
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.core.dependencies import get_database, require_permission
from backend.app.schemas.domain import AssetIn
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])


def _public_asset(document: dict[str, Any]) -> dict[str, Any]:
    document["asset_id"] = document.pop("_id")
    return document


@router.get("")
async def list_assets(
    search: str | None = Query(default=None, max_length=120),
    criticality: str | None = None,
    monitoring_status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("assets:read")),
) -> dict[str, Any]:
    """Search the asset inventory with bounded pagination."""

    filters: dict[str, Any] = {}
    if criticality in {"low", "medium", "high", "critical"}:
        filters["criticality"] = criticality
    if monitoring_status in {"active", "inactive", "unknown"}:
        filters["monitoring_status"] = monitoring_status
    if search:
        literal = re.escape(search.strip())
        filters["$or"] = [
            {"hostname": {"$regex": literal, "$options": "i"}},
            {"ip_address": {"$regex": literal, "$options": "i"}},
            {"operating_system": {"$regex": literal, "$options": "i"}},
        ]
    total = await database.assets.count_documents(filters)
    items = await database.assets.find(filters).sort("hostname", 1).skip((page - 1) * page_size).limit(page_size).to_list(length=page_size)
    return {"items": [_public_asset(item) for item in items], "page": page, "page_size": page_size, "total": total}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetIn,
    user: dict[str, Any] = Depends(require_permission("assets:write")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Register an authorized monitored asset."""

    if await database.assets.find_one({"hostname": payload.hostname}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="An asset with this hostname already exists")
    document = payload.model_dump()
    document.update(
        {
            "_id": str(uuid4()),
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
            "last_seen": None,
        }
    )
    await database.assets.insert_one(document)
    await write_audit(database, user["username"], "asset_created", "asset", document["_id"])
    return _public_asset(document)


@router.get("/{asset_id}")
async def get_asset(
    asset_id: str,
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("assets:read")),
) -> dict[str, Any]:
    """Show one asset and its recent event history."""

    asset = await database.assets.find_one({"_id": asset_id})
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    history = await database.events.find({"hostname": asset["hostname"]}).sort("timestamp", -1).limit(20).to_list(length=20)
    asset["recent_events"] = [
        {**event, "event_id": event.pop("_id")} for event in history
    ]
    return _public_asset(asset)


@router.put("/{asset_id}")
async def update_asset(
    asset_id: str,
    payload: AssetIn,
    user: dict[str, Any] = Depends(require_permission("assets:write")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Update an asset's inventory metadata."""

    current = await database.assets.find_one({"_id": asset_id})
    if current is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    collision = await database.assets.find_one(
        {"hostname": payload.hostname, "_id": {"$ne": asset_id}}, {"_id": 1}
    )
    if collision:
        raise HTTPException(status_code=409, detail="An asset with this hostname already exists")
    values = payload.model_dump()
    values["updated_at"] = datetime.now(timezone.utc)
    await database.assets.update_one({"_id": asset_id}, {"$set": values})
    await write_audit(database, user["username"], "asset_updated", "asset", asset_id)
    updated = await database.assets.find_one({"_id": asset_id})
    return _public_asset(updated)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: str,
    user: dict[str, Any] = Depends(require_permission("assets:delete")),
    database: Any = Depends(get_database),
) -> None:
    """Remove an asset record; collected events remain available as evidence."""

    result = await database.assets.delete_one({"_id": asset_id})
    if not result.deleted_count:
        raise HTTPException(status_code=404, detail="Asset not found")
    await write_audit(database, user["username"], "asset_deleted", "asset", asset_id)
