"""Detection rule reference and append-only audit log query endpoints."""

from datetime import datetime, timezone
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pymongo.errors import DuplicateKeyError

from backend.app.core.dependencies import get_database, require_permission
from backend.app.core.tenancy import tenant_record_id
from backend.app.schemas.domain import DetectionRuleUpdate
from backend.app.services.audit import write_audit

router = APIRouter(tags=["operations"])

_RULES = [
    {
        "rule_id": "BS-AUTH-001",
        "name": "Repeated authentication failures",
        "description": "Five or more failed authentications for one username and host in a rolling ten-minute window.",
        "severity": "high",
        "confidence": 75,
        "required_fields": ["timestamp", "hostname", "username", "event_type"],
        "threshold": 5,
        "time_window_minutes": 10,
        "mitre": [{"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"}],
        "false_positive_considerations": ["Misconfigured services", "User typing errors", "Shared kiosk accounts"],
        "investigation_steps": ["Review source addresses", "Confirm expected account activity", "Check for a later successful login"],
        "enabled": True,
    },
    {
        "rule_id": "BS-AUTH-002",
        "name": "Successful login after repeated failures",
        "description": "A successful authentication follows at least three failures for one username and host within fifteen minutes.",
        "severity": "high",
        "confidence": 80,
        "required_fields": ["timestamp", "hostname", "username", "event_type"],
        "threshold": 3,
        "time_window_minutes": 15,
        "mitre": [{"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"}],
        "false_positive_considerations": ["Password resets", "Expired cached credentials", "Users switching devices"],
        "investigation_steps": ["Validate the login with the user", "Review source address and device", "Examine nearby events for account changes"],
        "enabled": True,
    },
    {
        "rule_id": "BS-AUTH-003",
        "name": "Successful login from a new source address",
        "description": "A successful login uses a source address absent from a baseline of at least ten successful logins for that account and host during the last 30 days.",
        "severity": "medium",
        "confidence": 55,
        "required_fields": ["timestamp", "hostname", "username", "source_ip", "event_type"],
        "threshold": 10,
        "time_window_minutes": 43200,
        "mitre": [{"tactic": "Initial Access", "technique_id": "T1078", "technique": "Valid Accounts"}],
        "false_positive_considerations": ["Travel or VPN changes", "New managed devices", "Sparse login history"],
        "investigation_steps": ["Confirm the user and managed device", "Review VPN and location context", "Check nearby authentication and account-change alerts"],
        "enabled": True,
    },
    {
        "rule_id": "BS-WIN-001",
        "name": "Windows security group membership changed",
        "description": "Windows Security events 4728, 4732, or 4756 show an account being added to a security group.",
        "severity": "high",
        "confidence": 70,
        "required_fields": ["timestamp", "hostname", "raw_event.event_id"],
        "threshold": 1,
        "time_window_minutes": 0,
        "mitre": [{"tactic": "Persistence", "technique_id": "T1098", "technique": "Account Manipulation"}],
        "false_positive_considerations": ["Approved access requests", "Group maintenance", "Identity-management automation"],
        "investigation_steps": ["Identify the actor and target account", "Validate the change ticket", "Review the group's resulting privileges"],
        "enabled": True,
    },
    {
        "rule_id": "BS-WIN-002",
        "name": "Windows audit policy changed",
        "description": "Windows Security event 4719 indicates an audit-policy change.",
        "severity": "high",
        "confidence": 70,
        "required_fields": ["timestamp", "hostname", "raw_event.event_id"],
        "threshold": 1,
        "time_window_minutes": 0,
        "mitre": [{"tactic": "Defense Evasion", "technique_id": "T1562.002", "technique": "Disable Windows Event Logging"}],
        "false_positive_considerations": ["Approved audit policy changes", "Authorized log maintenance"],
        "investigation_steps": ["Check the actor and change window", "Review adjacent administrative events", "Verify centralized log forwarding health"],
        "enabled": True,
    },
    {
        "rule_id": "BS-WIN-003",
        "name": "Windows Security audit log cleared",
        "description": "Windows Security event 1102 records that the Security audit log was cleared.",
        "severity": "critical",
        "confidence": 80,
        "required_fields": ["timestamp", "hostname", "raw_event.event_id"],
        "threshold": 1,
        "time_window_minutes": 0,
        "mitre": [{"tactic": "Defense Evasion", "technique_id": "T1070.001", "technique": "Clear Windows Event Logs"}],
        "false_positive_considerations": ["Authorized log maintenance"],
        "investigation_steps": ["Verify the actor and maintenance window", "Review adjacent administrative events", "Check independent log forwarding for a gap"],
        "enabled": True,
    },
    {
        "rule_id": "BS-LAB-001",
        "name": "Lab-tagged process execution requires review",
        "description": "A Sysmon process-creation event with the explicit lab_suspicious_process triage tag is surfaced for analyst review.",
        "severity": "medium",
        "confidence": 50,
        "required_fields": ["source", "event_type", "tags"],
        "threshold": 1,
        "time_window_minutes": 0,
        "mitre": [],
        "false_positive_considerations": ["The tag is a review hint and does not assert malicious behavior"],
        "investigation_steps": ["Review the process event and its parent", "Confirm why the lab tag was applied", "Keep conclusions limited to available evidence"],
        "enabled": True,
    },
    {
        "rule_id": "BS-INTEL-001",
        "name": "Event matched a locally cached suspicious IP",
        "description": "An event source IP matched an analyst-supplied local threat-indicator cache entry marked suspicious.",
        "severity": "high",
        "confidence": 50,
        "required_fields": ["source_ip", "local_indicator.assessment"],
        "threshold": 1,
        "time_window_minutes": 0,
        "mitre": [],
        "false_positive_considerations": ["Indicator may be stale", "Shared infrastructure can host benign traffic", "Confidence depends on the supplied source"],
        "investigation_steps": ["Review the indicator source and update time", "Validate nearby event context", "Do not infer maliciousness from a cache match alone"],
        "enabled": True,
    },
]


@router.get("/api/v1/detections", tags=["detections"])
async def list_detection_rules(
    database: Any = Depends(get_database),
    user: dict[str, Any] = Depends(require_permission("detections:read")),
) -> dict[str, Any]:
    """List shipped rules combined with this organization's current rule controls."""

    configs = await database.detection_rules.find(
        {}, {"rule_id": 1, "enabled": 1, "version": 1, "updated_at": 1, "history": 1}
    ).to_list(length=100)
    by_rule = {item["rule_id"]: item for item in configs}
    items = []
    for rule in _RULES:
        config = by_rule.get(rule["rule_id"], {})
        items.append(
            {
                **rule,
                "enabled": config.get("enabled", True),
                "config_version": config.get("version", 0),
                "updated_at": config.get("updated_at"),
                "change_history": config.get("history", []) if user.get("role") == "admin" else [],
            }
        )
    return {"items": items, "total": len(items)}


@router.patch("/api/v1/detections/{rule_id}", tags=["detections"])
async def update_detection_rule(
    rule_id: str,
    payload: DetectionRuleUpdate,
    user: dict[str, Any] = Depends(require_permission("detections:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Enable or disable a shipped detection rule with optimistic concurrency."""
    if not any(rule["rule_id"] == rule_id for rule in _RULES):
        raise HTTPException(status_code=404, detail="Detection rule not found")

    config_id = tenant_record_id(database.tenant_id, rule_id)
    current = await database.detection_rules.find_one({"_id": config_id})
    current_version = int(current.get("version", 0)) if current else 0
    if payload.expected_version != current_version:
        raise HTTPException(status_code=409, detail="Detection rule changed; refresh and try again")

    now = datetime.now(timezone.utc)
    version_filter: dict[str, Any] = {"_id": config_id}
    if current and "version" in current:
        version_filter["version"] = current_version
    else:
        version_filter["version"] = {"$exists": False}
    try:
        result = await database.detection_rules.update_one(
            version_filter,
            {
                "$set": {
                    "rule_id": rule_id,
                    "enabled": payload.enabled,
                    "updated_at": now,
                    "updated_by": user["username"],
                },
                "$setOnInsert": {"created_at": now},
                "$inc": {"version": 1},
                "$push": {
                    "history": {
                        "version": current_version + 1,
                        "enabled": payload.enabled,
                        "changed_at": now,
                        "changed_by": user["username"],
                    }
                },
            },
            upsert=True,
        )
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Detection rule changed; refresh and try again") from None
    if result.matched_count != 1 and result.upserted_id is None:
        raise HTTPException(status_code=409, detail="Detection rule changed; refresh and try again")

    await write_audit(
        database,
        user["username"],
        "detection_rule_updated",
        "detection_rule",
        rule_id,
        {"enabled": payload.enabled, "previous_version": current_version, "version": current_version + 1},
    )
    return {
        "rule_id": rule_id,
        "enabled": payload.enabled,
        "config_version": current_version + 1,
        "updated_at": now,
    }


@router.get("/api/v1/audit", tags=["audit"])
async def list_audit_logs(
    actor: str | None = None,
    action: str | None = None,
    search: str | None = Query(default=None, max_length=120),
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("audit:read")),
) -> dict[str, Any]:
    """Read audit events; no API route exposes update or delete operations."""

    filters: dict[str, Any] = {}
    if actor:
        filters["actor"] = actor[:128]
    if action:
        filters["action"] = action[:100]
    if search:
        literal = re.escape(search.strip())
        filters["$or"] = [
            {"actor": {"$regex": literal, "$options": "i"}},
            {"action": {"$regex": literal, "$options": "i"}},
            {"target_type": {"$regex": literal, "$options": "i"}},
        ]
    if start or end:
        bounds: dict[str, datetime] = {}
        if start:
            bounds["$gte"] = start.replace(tzinfo=timezone.utc) if start.tzinfo is None else start.astimezone(timezone.utc)
        if end:
            bounds["$lte"] = end.replace(tzinfo=timezone.utc) if end.tzinfo is None else end.astimezone(timezone.utc)
        filters["timestamp"] = bounds
    total = await database.audit_logs.count_documents(filters)
    items = await database.audit_logs.find(filters).sort("timestamp", -1).skip((page - 1) * page_size).limit(page_size).to_list(length=page_size)
    public_items = [{**item, "audit_id": item.pop("_id")} for item in items]
    return {"items": public_items, "page": page, "page_size": page_size, "total": total}
