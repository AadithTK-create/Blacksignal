"""Explicit, clearly-labelled simulated data import for portfolio demonstrations."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from fastapi import APIRouter, Depends, HTTPException

from backend.app.core.dependencies import get_database, require_permission
from backend.app.core.tenancy import tenant_record_id
from backend.app.detections.engine import evaluate_event
from backend.app.schemas.domain import EventIn
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/demo", tags=["demo"])


@router.post("/import")
async def import_demo_data(
    user: dict[str, Any] = Depends(require_permission("demo:import")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Insert a small idempotent synthetic authentication sequence on explicit request."""

    if await database.events.find_one({"simulated": True}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Simulated events are already present")

    now = datetime.now(timezone.utc)
    hostname = "lab-windows-01"
    await database.assets.update_one(
        {"hostname": hostname},
        {
            "$setOnInsert": {
                "_id": f"{database.tenant_id}:demo-asset-lab-windows-01",
                "hostname": hostname,
                "ip_address": "192.0.2.10",
                "operating_system": "Windows 11 (simulated lab asset)",
                "device_type": "workstation",
                "environment": "demo-lab",
                "criticality": "high",
                "owner": "BLACKSIGNAL demo lab",
                "monitoring_status": "active",
                "last_seen": now,
                "created_at": now,
                "updated_at": now,
                "simulated": True,
            }
        },
        upsert=True,
    )

    sequence = [
        ("failed_login", "A simulated authentication failure was recorded.", -8),
        ("failed_login", "A simulated authentication failure was recorded.", -7),
        ("failed_login", "A simulated authentication failure was recorded.", -6),
        ("failed_login", "A simulated authentication failure was recorded.", -5),
        ("failed_login", "A simulated authentication failure was recorded.", -4),
        ("successful_login", "A simulated successful authentication followed the failures.", -2),
    ]
    inserted = 0
    alerts_created = 0
    for index, (event_type, message, minutes_ago) in enumerate(sequence, start=1):
        timestamp = now + timedelta(minutes=minutes_ago)
        stable_id = str(uuid5(NAMESPACE_URL, f"blacksignal-demo-auth-v1-{database.tenant_id}-{index}"))
        payload = EventIn(
            event_id=f"demo-{stable_id}",
            timestamp=timestamp,
            hostname=hostname,
            host_id="demo-windows-01",
            username="demo.user",
            source="json",
            category="authentication",
            event_type=event_type,
            source_ip="192.0.2.44",
            severity="medium" if event_type == "failed_login" else "low",
            raw_event={"simulated": True, "message": message, "lab_notice": "Synthetic event; not collected from a real system."},
            tags=["simulated", "demo", "authorized-lab"],
            simulated=True,
        )
        document = payload.model_dump()
        source_event_id = document.pop("event_id")
        document["source_event_id"] = source_event_id
        document["_id"] = tenant_record_id(database.tenant_id, source_event_id)
        document["ingested_at"] = now
        document["normalized"] = True
        document["processing_status"] = "complete"
        document["processing_attempts"] = 1
        document["processed_at"] = now
        await database.events.insert_one(document)
        inserted += 1
        alerts_created += len(await evaluate_event(database, document))

    await database.collectors.update_one(
        {"hostname": hostname, "source": "json"},
        {
            "$set": {"hostname": hostname, "source": "json", "last_seen": now, "status": "demo"},
            "$inc": {"events_received": inserted},
            "$setOnInsert": {"_id": f"{database.tenant_id}:lab-windows-01:json"},
        },
        upsert=True,
    )
    await write_audit(database, user["username"], "simulated_data_imported", "event_batch", metadata={"events": inserted})
    return {
        "simulated": True,
        "events_inserted": inserted,
        "alerts_created": alerts_created,
        "notice": "All imported records are labelled simulated and did not come from monitored systems.",
    }
