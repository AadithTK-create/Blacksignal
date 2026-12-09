"""Transparent, bounded risk scoring for alerts and incidents."""

from typing import Any

_SEVERITY_POINTS = {"low": 10, "medium": 25, "high": 45, "critical": 60}
_CRITICALITY_POINTS = {"low": 0, "medium": 8, "high": 18, "critical": 25}


def score_risk(
    severity: str,
    confidence: int,
    asset_criticality: str = "medium",
    related_events: int = 1,
    correlated_alerts: int = 0,
) -> dict[str, Any]:
    """Score an alert from explicit factors and return a human-readable breakdown."""

    severity_points = _SEVERITY_POINTS.get(severity, 10)
    confidence_points = round(max(0, min(confidence, 100)) * 0.2)
    asset_points = _CRITICALITY_POINTS.get(asset_criticality, 8)
    evidence_points = min(max(related_events - 1, 0) * 2, 10)
    correlation_points = min(max(correlated_alerts, 0) * 3, 15)
    total = min(
        100,
        severity_points + confidence_points + asset_points + evidence_points + correlation_points,
    )
    level = "critical" if total >= 80 else "high" if total >= 60 else "medium" if total >= 35 else "low"
    return {
        "risk_score": total,
        "risk_level": level,
        "score_explanation": {
            "severity": severity_points,
            "confidence": confidence_points,
            "asset_criticality": asset_points,
            "related_events": evidence_points,
            "correlated_alerts": correlation_points,
            "formula": "min(100, severity + confidence*0.2 + asset + event_context + alert_context)",
        },
    }
