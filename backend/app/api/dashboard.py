"""Dashboard metrics computed directly from persisted BLACKSIGNAL data."""

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends

from backend.app.core.dependencies import get_database, require_permission

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("")
async def dashboard(
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("dashboard:read")),
) -> dict[str, Any]:
    """Return real persisted counts and seven days of event activity."""

    now = datetime.now(timezone.utc)
    start = datetime.combine(now.date() - timedelta(days=6), datetime.min.time(), tzinfo=timezone.utc)
    events_total = await database.events.count_documents({})
    assets_total = await database.assets.count_documents({})
    alerts_total = await database.alerts.count_documents({})
    new_alerts = await database.alerts.count_documents({"status": "new"})
    open_incidents = await database.incidents.count_documents(
        {"status": {"$in": ["open", "investigating", "contained"]}}
    )

    event_cursor = await database.events.aggregate(
        [
            {"$match": {"timestamp": {"$gte": start, "$lte": now}}},
            {
                "$group": {
                    "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp", "timezone": "UTC"}},
                    "count": {"$sum": 1},
                }
            },
        ]
    )
    event_groups = await event_cursor.to_list(length=7)
    by_day = {item["_id"]: item["count"] for item in event_groups}
    events_over_time = [
        {"date": (start + timedelta(days=index)).date().isoformat(), "count": by_day.get((start + timedelta(days=index)).date().isoformat(), 0)}
        for index in range(7)
    ]

    alert_cursor = await database.alerts.aggregate(
        [
            {"$match": {"timestamp": {"$gte": start, "$lte": now}}},
            {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp", "timezone": "UTC"}}, "count": {"$sum": 1}}},
        ]
    )
    alert_groups = await alert_cursor.to_list(length=7)
    alert_by_day = {item["_id"]: item["count"] for item in alert_groups}
    alerts_over_time = [
        {"date": (start + timedelta(days=index)).date().isoformat(), "count": alert_by_day.get((start + timedelta(days=index)).date().isoformat(), 0)}
        for index in range(7)
    ]

    detection_cursor = await database.alerts.aggregate(
        [{"$group": {"_id": "$rule_id", "count": {"$sum": 1}}}, {"$sort": {"count": -1}}, {"$limit": 5}]
    )
    detection_activity = [
        {"rule_id": row.get("_id") or "unknown", "count": row["count"]}
        for row in await detection_cursor.to_list(length=5)
    ]

    severity_counts = {
        severity: await database.incidents.count_documents({"severity": severity, "status": {"$ne": "closed"}})
        for severity in ("critical", "high", "medium", "low")
    }
    risk_cursor = await database.incidents.aggregate(
        [
            {"$match": {"status": {"$in": ["open", "investigating", "contained"]}}},
            {"$group": {"_id": "$risk_level", "count": {"$sum": 1}}},
        ]
    )
    risk_overview = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in await risk_cursor.to_list(length=4):
        if item.get("_id") in risk_overview:
            risk_overview[item["_id"]] = item["count"]
    top_asset_cursor = await database.events.aggregate(
        [
            {"$match": {"timestamp": {"$gte": start, "$lte": now}}},
            {"$group": {"_id": "$hostname", "events": {"$sum": 1}}},
            {"$sort": {"events": -1}},
            {"$limit": 5},
        ]
    )
    top_asset_docs = await top_asset_cursor.to_list(length=5)
    recent_docs = await database.incidents.find(
        {},
        {"title": 1, "severity": 1, "risk_score": 1, "status": 1, "created_at": 1, "affected_assets": 1, "simulated": 1, "contains_simulated_data": 1},
    ).sort("updated_at", -1).limit(5).to_list(length=5)
    collectors = await database.collectors.find(
        {}, {"hostname": 1, "source": 1, "status": 1, "last_seen": 1, "events_received": 1}
    ).sort("last_seen", -1).limit(20).to_list(length=20)
    collector_items = [
        {
            key: value for key, value in collector.items() if key != "_id"
        }
        | {
            "collector_id": collector["_id"],
            "is_healthy": collector.get("status") == "healthy"
            and isinstance(collector.get("last_seen"), datetime)
            and (now - collector["last_seen"].astimezone(timezone.utc)).total_seconds() <= 900,
        }
        for collector in collectors
    ]
    recent_incidents = [
        {key: value for key, value in incident.items() if key != "_id"} | {"incident_id": incident["_id"]}
        for incident in recent_docs
    ]
    top_assets = [
        {"hostname": item["_id"], "events": item["events"]} for item in top_asset_docs
    ]
    simulated_events = await database.events.count_documents({"simulated": True})
    queue_status = {
        state: await database.events.count_documents({"processing_status": state})
        for state in ("pending", "processing", "dead_letter")
    }

    return {
        "generated_at": now,
        "totals": {
            "events": events_total,
            "assets": assets_total,
            "alerts": alerts_total,
            "new_alerts": new_alerts,
            "open_incidents": open_incidents,
        },
        "events_over_time": events_over_time,
        "alerts_over_time": alerts_over_time,
        "detection_activity": detection_activity,
        "risk_overview": risk_overview,
        "incidents_by_severity": severity_counts,
        "top_affected_assets": top_assets,
        "recent_incidents": recent_incidents,
        "collectors": collector_items,
        "simulated_events": simulated_events,
        "ingestion_queue": queue_status,
        "data_source": "mongodb",
    }
