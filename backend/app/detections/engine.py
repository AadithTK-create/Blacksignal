"""Initial explainable authentication detections and alert correlation."""

from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Any
from uuid import uuid4

from backend.app.services.risk import score_risk

_FAILED_TYPES = {"failed_login", "authentication_failure", "logon_failure", "4625"}
_SUCCESS_TYPES = {"successful_login", "authentication_success", "logon_success", "4624"}
_GROUP_CHANGE_IDS = {"4728", "4732", "4756"}
_AUDIT_CHANGE_IDS = {"4719", "1102"}


def _merge_incident_state(incident: dict[str, Any], alert: dict[str, Any]) -> dict[str, Any]:
    """Keep incident severity, risk, and simulation labels current as alerts correlate."""

    severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    severity = max(
        (incident.get("severity", "low"), alert.get("severity", "low")),
        key=lambda value: severity_order.get(value, 0),
    )
    previous_score = incident.get("risk_score", 0)
    incoming_score = alert.get("risk_score", 0)
    return {
        "risk_score": max(previous_score, incoming_score),
        "risk_level": alert.get("risk_level", "low") if incoming_score > previous_score else incident.get("risk_level", "low"),
        "severity": severity,
        "simulated": incident.get("simulated", False) and alert.get("simulated", False),
        "contains_simulated_data": incident.get("contains_simulated_data", incident.get("simulated", False))
        or alert.get("contains_simulated_data", alert.get("simulated", False)),
    }


def _event_family(event_type: str) -> str | None:
    value = event_type.strip().lower().replace(" ", "_")
    if value in _FAILED_TYPES:
        return "failure"
    if value in _SUCCESS_TYPES:
        return "success"
    return None


async def evaluate_event(database: Any, event: dict[str, Any]) -> list[dict[str, Any]]:
    """Evaluate an accepted normalized event and create supported detections."""

    family = _event_family(event.get("event_type", ""))
    username = event.get("username")
    hostname = event.get("hostname")
    if not hostname:
        return []

    rule_configs = await database.detection_rules.find(
        {}, {"rule_id": 1, "enabled": 1}
    ).to_list(length=100)
    rule_states = {item["rule_id"]: item.get("enabled", True) for item in rule_configs}

    def rule_enabled(rule_id: str) -> bool:
        return rule_states.get(rule_id, True)

    timestamp = event["timestamp"]
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    findings: list[dict[str, Any]] = []

    # A cached analyst-supplied indicator is local-only and never triggers a provider lookup.
    source_ip = event.get("source_ip")
    if source_ip and rule_enabled("BS-INTEL-001"):
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError:
            source_ip = None
    if source_ip and rule_enabled("BS-INTEL-001"):
        from backend.app.api.threat_intelligence import _key

        indicator = await database.threat_indicators.find_one(
            {"_id": _key("ip", source_ip, getattr(database, "tenant_id", "default")), "assessment": "suspicious"},
            {"source": 1, "confidence": 1},
        )
        if indicator:
            finding = await _create_alert(
                database,
                rule_id="BS-INTEL-001",
                title="Event matched a locally cached suspicious IP",
                description="The event source address matches an analyst-supplied local indicator. Validate the indicator source and event context; a match alone does not confirm malicious activity.",
                severity="high",
                confidence=min(int(indicator.get("confidence", 50)), 80),
                hostname=hostname,
                username=username or "unknown",
                events=[event],
                timestamp=timestamp,
                dedupe_key=f"BS-INTEL-001:{event['_id']}",
                evidence_note=f"Source address matched local cache source: {indicator.get('source', 'unspecified')}.",
                mitre=[],
            )
            if finding:
                findings.append(finding)

    # These Windows security events indicate a group membership change, not merely an
    # elevated logon token. They still require change-window and administrator review.
    raw_event = event.get("raw_event", {})
    event_id = str(raw_event.get("event_id", "")) if isinstance(raw_event, dict) else ""
    if event.get("source") == "windows_event" and event_id in _GROUP_CHANGE_IDS and rule_enabled("BS-WIN-001"):
        finding = await _create_alert(
            database,
            rule_id="BS-WIN-001",
            title="Windows security group membership changed",
            description="A Windows security event records a user being added to a security group. Verify the actor, target group, change ticket, and resulting privileges.",
            severity="high",
            confidence=70,
            hostname=hostname,
            username=username or "unknown",
            events=[event],
            timestamp=timestamp,
            dedupe_key=f"BS-WIN-001:{event['_id']}",
            evidence_note=f"Windows Security event {event_id} records a group membership change.",
            mitre=[{"tactic": "Persistence", "technique_id": "T1098", "technique": "Account Manipulation"}],
        )
        if finding:
            findings.append(finding)

    if event.get("source") == "windows_event" and event_id in _AUDIT_CHANGE_IDS and rule_enabled("BS-WIN-002" if event_id == "4719" else "BS-WIN-003"):
        cleared = event_id == "1102"
        finding = await _create_alert(
            database,
            rule_id="BS-WIN-003" if cleared else "BS-WIN-002",
            title="Windows Security audit log cleared" if cleared else "Windows audit policy changed",
            description="A Windows event indicates an audit policy change or Security log clear. Verify that the action was approved and review adjacent administrative activity.",
            severity="critical" if cleared else "high",
            confidence=80 if cleared else 70,
            hostname=hostname,
            username=username or "unknown",
            events=[event],
            timestamp=timestamp,
            dedupe_key=f"BS-WIN-{'003' if cleared else '002'}:{event['_id']}",
            evidence_note=f"Windows Security event {event_id} records an audit logging change.",
            mitre=[{"tactic": "Defense Evasion", "technique_id": "T1070.001", "technique": "Clear Windows Event Logs"}] if cleared else [{"tactic": "Defense Evasion", "technique_id": "T1562.002", "technique": "Disable Windows Event Logging"}],
        )
        if finding:
            findings.append(finding)

    if event.get("source") == "sysmon" and event.get("event_type") == "process_create" and "lab_suspicious_process" in event.get("tags", []) and rule_enabled("BS-LAB-001"):
        process = (event.get("process_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        technique = [{"tactic": "Execution", "technique_id": "T1059.001", "technique": "PowerShell"}] if process in {"powershell.exe", "pwsh.exe"} else []
        finding = await _create_alert(
            database,
            rule_id="BS-LAB-001",
            title="Lab-tagged process execution requires review",
            description="An explicitly lab-tagged Sysmon process event was submitted for investigation. The tag is a triage hint, not a finding that the process is malicious.",
            severity="medium",
            confidence=50,
            hostname=hostname,
            username=username or "unknown",
            events=[event],
            timestamp=timestamp,
            dedupe_key=f"BS-LAB-001:{event['_id']}",
            evidence_note="Event carried the explicit lab_suspicious_process review tag.",
            mitre=technique,
        )
        if finding:
            findings.append(finding)

    if family is None or not username:
        return findings

    if family == "failure" and rule_enabled("BS-AUTH-001"):
        window_start = timestamp - timedelta(minutes=10)
        failures = await database.events.find(
            {
                "hostname": hostname,
                "username": username,
                "timestamp": {"$gte": window_start, "$lte": timestamp},
                "event_type": {"$in": list(_FAILED_TYPES)},
            },
            {"_id": 1, "timestamp": 1, "source_ip": 1, "event_type": 1, "simulated": 1},
        ).to_list(length=20)
        if len(failures) >= 5:
            bucket = int(timestamp.timestamp() // 600)
            alert = await _create_alert(
                database,
                rule_id="BS-AUTH-001",
                title="Repeated authentication failures",
                description=(
                    f"At least five failed authentication events for {username} on {hostname} "
                    "were observed in a rolling ten-minute window. This pattern is suspicious "
                    "and requires investigation; it does not by itself confirm compromise."
                ),
                severity="high",
                confidence=75,
                hostname=hostname,
                username=username,
                events=failures,
                timestamp=timestamp,
                dedupe_key=f"BS-AUTH-001:{hostname}:{username}:{bucket}",
                evidence_note="Five or more matching authentication failures in ten minutes.",
                mitre=[{"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"}],
            )
            if alert:
                findings.append(alert)

    if family == "success":
        baseline_start = timestamp - timedelta(days=30)
        baseline_query = {
            "hostname": hostname,
            "username": username,
            "timestamp": {"$gte": baseline_start, "$lt": timestamp},
            "event_type": {"$in": list(_SUCCESS_TYPES)},
            "source_ip": {"$exists": True, "$ne": None},
        }
        if rule_enabled("BS-AUTH-003") and source_ip and await database.events.count_documents(baseline_query) >= 10 and not await database.events.find_one(
            {**baseline_query, "source_ip": source_ip}, {"_id": 1}
        ):
            finding = await _create_alert(
                database,
                rule_id="BS-AUTH-003",
                title="Successful login from a new source address",
                description="This account and host have at least ten successful logins in the last 30 days, but no prior successful login from this source address was found. Confirm whether the access is expected.",
                severity="medium",
                confidence=55,
                hostname=hostname,
                username=username,
                events=[event],
                timestamp=timestamp,
                dedupe_key=f"BS-AUTH-003:{hostname}:{username}:{source_ip}:{int(timestamp.timestamp() // 86400)}",
                evidence_note="The source address was absent from a baseline of at least ten successful logins over 30 days.",
                mitre=[{"tactic": "Initial Access", "technique_id": "T1078", "technique": "Valid Accounts"}],
            )
            if finding:
                findings.append(finding)
        if rule_enabled("BS-AUTH-002"):
            window_start = timestamp - timedelta(minutes=15)
            failures = await database.events.find(
                {
                    "hostname": hostname,
                    "username": username,
                    "timestamp": {"$gte": window_start, "$lt": timestamp},
                    "event_type": {"$in": list(_FAILED_TYPES)},
                },
                {"_id": 1, "timestamp": 1, "source_ip": 1, "event_type": 1, "simulated": 1},
            ).to_list(length=50)
            if len(failures) >= 3:
                evidence = failures + [{"_id": event["_id"], "timestamp": timestamp, "event_type": event["event_type"], "simulated": event.get("simulated", False)}]
                bucket = int(timestamp.timestamp() // 900)
                alert = await _create_alert(
                    database,
                    rule_id="BS-AUTH-002",
                    title="Successful login after repeated failures",
                    description=(
                        f"A successful authentication for {username} on {hostname} followed at "
                        f"least three failures within fifteen minutes. Review the account, source "
                        "address, and whether the login was expected."
                    ),
                    severity="high",
                    confidence=80,
                    hostname=hostname,
                    username=username,
                    events=evidence,
                    timestamp=timestamp,
                    dedupe_key=f"BS-AUTH-002:{hostname}:{username}:{bucket}",
                    evidence_note="A success event followed three or more failures in fifteen minutes.",
                    mitre=[{"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"}],
                )
                if alert:
                    findings.append(alert)

    return findings


async def _create_alert(
    database: Any,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: int,
    hostname: str,
    username: str,
    events: list[dict[str, Any]],
    timestamp: datetime,
    dedupe_key: str,
    evidence_note: str,
    mitre: list[dict[str, str]],
) -> dict[str, Any] | None:
    """Insert one deduplicated alert and link it to an explainably correlated incident."""

    existing = await database.alerts.find_one({"dedupe_key": dedupe_key})
    if existing:
        if not existing.get("incident_id"):
            await _correlate_alert(database, existing)
        return None
    asset = await database.assets.find_one({"hostname": hostname}, {"criticality": 1})
    since = timestamp - timedelta(hours=24)
    related_incident = await database.incidents.find_one(
        {
            "status": {"$in": ["open", "investigating", "contained"]},
            "created_at": {"$gte": since},
            "$or": [{"affected_assets": hostname}, {"affected_users": username}],
        },
        {"related_alert_ids": 1},
    )
    context = score_risk(
        severity,
        confidence,
        (asset or {}).get("criticality", "medium"),
        related_events=len(events),
        correlated_alerts=len((related_incident or {}).get("related_alert_ids", [])),
    )
    alert_id = str(uuid4())
    event_ids = list(dict.fromkeys(str(item["_id"]) for item in events if item.get("_id")))
    alert = {
        "_id": alert_id,
        "rule_id": rule_id,
        "rule_name": title,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        **context,
        "asset": hostname,
        "username": username,
        "related_event_ids": event_ids,
        "timestamp": timestamp,
        "status": "new",
        "assigned_analyst": None,
        "evidence": [{"note": evidence_note, "event_ids": event_ids}],
        "mitre": mitre,
        "simulated": bool(events) and all(item.get("simulated", False) for item in events),
        "contains_simulated_data": any(item.get("simulated", False) for item in events),
        "dedupe_key": dedupe_key,
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
        "history": [{"action": "created", "at": datetime.now(timezone.utc), "by": "detection-engine"}],
    }
    try:
        await database.alerts.insert_one(alert)
    except Exception as exc:
        # Duplicate-key races are benign; all other persistence failures must surface.
        from pymongo.errors import DuplicateKeyError

        if isinstance(exc, DuplicateKeyError):
            existing = await database.alerts.find_one({"dedupe_key": dedupe_key})
            if existing and not existing.get("incident_id"):
                await _correlate_alert(database, existing)
            return None
        raise
    await _correlate_alert(database, alert)
    return alert


async def _correlate_alert(database: Any, alert: dict[str, Any]) -> None:
    """Attach an alert to a recent open incident for the same host or user."""

    since = alert["timestamp"] - timedelta(hours=24)
    query = {
        "status": {"$in": ["open", "investigating", "contained"]},
        "created_at": {"$gte": since},
        "$or": [
            {"affected_assets": alert["asset"]},
            {"affected_users": alert["username"]},
        ],
    }
    incident = await database.incidents.find_one(query, sort=[("created_at", -1)])
    reason = "Same affected asset or user and within the 24-hour correlation window."
    now = datetime.now(timezone.utc)
    timeline_item = {
        "id": str(uuid4()),
        "type": "alert_correlated",
        "timestamp": alert["timestamp"],
        "summary": alert["title"],
        "alert_id": alert["_id"],
        "correlation_reason": reason,
    }
    if incident:
        if alert["_id"] in incident.get("related_alert_ids", []):
            await database.alerts.update_one(
                {"_id": alert["_id"]}, {"$set": {"incident_id": incident["_id"]}}
            )
            return
        new_alerts = list(dict.fromkeys(incident.get("related_alert_ids", []) + [alert["_id"]]))
        new_assets = list(dict.fromkeys(incident.get("affected_assets", []) + [alert["asset"]]))
        new_users = list(dict.fromkeys(incident.get("affected_users", []) + [alert["username"]]))
        updated_context = _merge_incident_state(incident, alert)
        await database.incidents.update_one(
            {"_id": incident["_id"]},
            {
                "$set": {
                    "related_alert_ids": new_alerts,
                    "affected_assets": new_assets,
                    "affected_users": new_users,
                    **updated_context,
                    "updated_at": now,
                },
                "$push": {"timeline": timeline_item, "correlation_explanations": reason},
            },
        )
        await database.alerts.update_one({"_id": alert["_id"]}, {"$set": {"incident_id": incident["_id"]}})
        return

    incident_id = str(uuid4())
    incident_doc = {
        "_id": incident_id,
        "title": f"Authentication activity on {alert['asset']}",
        "description": "Automatically grouped suspicious authentication alerts. Analyst review is required.",
        "severity": alert["severity"],
        "risk_score": alert["risk_score"],
        "risk_level": alert["risk_level"],
        "status": "open",
        "related_alert_ids": [alert["_id"]],
        "affected_assets": [alert["asset"]],
        "affected_users": [alert["username"]],
        "created_at": now,
        "updated_at": now,
        "assigned_analyst": None,
        "timeline": [timeline_item],
        "correlation_explanations": ["Initial incident created from a new detection alert."],
        "investigation_notes": [],
        "resolution": None,
        "closure_reason": None,
        "simulated": alert.get("simulated", False),
        "contains_simulated_data": alert.get("contains_simulated_data", alert.get("simulated", False)),
    }
    await database.incidents.insert_one(incident_doc)
    await database.alerts.update_one({"_id": alert["_id"]}, {"$set": {"incident_id": incident_id}})
