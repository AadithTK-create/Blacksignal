"""Opt-in advisory assistance for analysts reviewing incident evidence."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from backend.app.core.config import get_settings
from backend.app.core.dependencies import get_database, require_permission
from backend.app.core.rate_limit import allow_attempt
from backend.app.schemas.domain import AssistantRequest
from backend.app.services.assistant import minimize_incident_evidence, request_incident_advice
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/assistant", tags=["assistant"])


@router.get("/status")
async def assistant_status(
    _: dict[str, Any] = Depends(require_permission("assistant:status")),
) -> dict[str, Any]:
    """Expose readiness and model identifier, never the provider credential."""

    settings = get_settings()
    configured = bool(settings.openai_api_key.get_secret_value())
    return {
        "enabled": configured,
        "provider": "OpenAI Responses API" if configured else None,
        "model": settings.ai_model if configured else None,
        "privacy": "Only bounded incident metadata and normalized event fields are sent on analyst request; raw logs, notes, usernames, hostnames, and IP addresses are excluded.",
    }


@router.post("/incidents/{incident_id}")
async def assist_incident(
    incident_id: str,
    payload: AssistantRequest,
    user: dict[str, Any] = Depends(require_permission("assistant:use")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Generate an analyst-requested summary or recommendations from bounded evidence."""

    settings = get_settings()
    if not settings.openai_api_key.get_secret_value():
        raise HTTPException(status_code=503, detail="AI assistance is not configured")
    if not await allow_attempt(database, f"assistant:{user['_id']}", limit=5, window_seconds=60):
        raise HTTPException(status_code=429, detail="Assistant request limit reached; try again shortly")
    incident = await database.incidents.find_one({"_id": incident_id})
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = await database.alerts.find(
        {"_id": {"$in": incident.get("related_alert_ids", [])}},
        {"rule_id": 1, "severity": 1, "confidence": 1, "risk_score": 1, "risk_level": 1, "status": 1, "timestamp": 1, "mitre": 1, "related_event_ids": 1, "simulated": 1},
    ).sort("timestamp", 1).limit(20).to_list(length=20)
    event_ids = list(dict.fromkeys(event_id for alert in alerts for event_id in alert.get("related_event_ids", [])))[:200]
    events = await database.events.find(
        {"_id": {"$in": event_ids}},
        {"timestamp": 1, "event_type": 1, "category": 1, "source": 1, "severity": 1, "simulated": 1},
    ).sort("timestamp", 1).limit(200).to_list(length=200)
    evidence = minimize_incident_evidence(incident, alerts, events)
    try:
        advice = await request_incident_advice(payload.task, evidence)
    except RuntimeError as exc:
        reason = str(exc)
        if reason == "AssistantNotConfigured":
            raise HTTPException(status_code=503, detail="AI assistance is not configured") from None
        raise HTTPException(status_code=502, detail="AI provider is temporarily unavailable") from None
    await write_audit(
        database,
        user["username"],
        "ai_assistance_requested",
        "incident",
        incident_id,
        {"task": payload.task, "model": settings.ai_model, "sent_raw_events": False},
    )
    return {
        "task": payload.task,
        "advisory": advice,
        "disclaimer": "AI-generated advisory based only on the bounded evidence supplied. Verify every statement against the incident record; do not treat recommendations as actions or confirmed findings.",
        "provider": "OpenAI Responses API",
        "model": settings.ai_model,
        "evidence_counts": {"alerts": len(evidence["alerts"]), "events": len(evidence["normalized_events"]), "timeline_entries": len(evidence["timeline"])},
        "identifiers_redacted": True,
    }
