"""Local-only threat indicator cache; no internal data is sent to providers."""

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.core.dependencies import get_database, require_permission
from backend.app.schemas.domain import IndicatorIn
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["threat-intelligence"])


def normalize_indicator(kind: str, value: str) -> str:
    candidate = value.strip().lower()
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            raise HTTPException(status_code=422, detail="Indicator is not a valid IP address") from None
    if kind == "hash":
        if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", candidate):
            raise HTTPException(status_code=422, detail="Hash must be MD5, SHA-1, or SHA-256 hexadecimal")
        return candidate
    candidate = candidate.rstrip(".")
    if len(candidate) > 253 or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", candidate
    ):
        raise HTTPException(status_code=422, detail="Indicator is not a valid domain name")
    return candidate


def _key(kind: str, value: str, tenant_id: str = "default") -> str:
    return hashlib.sha256(f"{tenant_id}:{kind}:{value}".encode()).hexdigest()


@router.get("")
async def list_cached_indicators(
    indicator_type: str | None = None,
    assessment: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("threat_intelligence:read")),
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if indicator_type in {"ip", "domain", "hash"}:
        filters["indicator_type"] = indicator_type
    if assessment in {"suspicious", "benign"}:
        filters["assessment"] = assessment
    total = await database.threat_indicators.count_documents(filters)
    rows = await database.threat_indicators.find(filters).sort("updated_at", -1).skip((page - 1) * page_size).limit(page_size).to_list(length=page_size)
    items = [{key: value for key, value in row.items() if key != "_id"} | {"indicator_id": row["_id"]} for row in rows]
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.get("/lookup")
async def lookup_indicator(
    indicator_type: str = Query(pattern="^(ip|domain|hash)$"),
    value: str = Query(min_length=1, max_length=255),
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("threat_intelligence:read")),
) -> dict[str, Any]:
    """Search the local indicator cache without making external requests."""

    normalized = normalize_indicator(indicator_type, value)
    record = await database.threat_indicators.find_one(
        {"_id": _key(indicator_type, normalized, database.tenant_id)}
    )
    return {
        "indicator_type": indicator_type,
        "value": normalized,
        "found": record is not None,
        "assessment": record.get("assessment", "unknown") if record else "unknown",
        "source": record.get("source", "local cache only") if record else "local cache only",
        "confidence": record.get("confidence", 0) if record else 0,
        "notes": record.get("notes") if record else None,
        "checked_at": datetime.now(timezone.utc),
        "external_lookup_performed": False,
        "limitation": "A local cache miss is unknown, not evidence that an indicator is safe.",
    }


@router.post("/cache", status_code=201)
async def add_indicator(
    payload: IndicatorIn,
    user: dict[str, Any] = Depends(require_permission("threat_intelligence:write")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Store an analyst-supplied indicator assessment in the local cache."""

    normalized = normalize_indicator(payload.indicator_type, payload.value)
    now = datetime.now(timezone.utc)
    record = {
        "_id": _key(payload.indicator_type, normalized, database.tenant_id),
        "indicator_type": payload.indicator_type,
        "value": normalized,
        "assessment": payload.assessment,
        "source": payload.source,
        "confidence": payload.confidence,
        "notes": payload.notes,
        "updated_by": user["username"],
        "updated_at": now,
    }
    await database.threat_indicators.replace_one({"_id": record["_id"]}, record, upsert=True)
    await write_audit(database, user["username"], "threat_indicator_cached", "indicator", record["_id"], {"type": payload.indicator_type, "assessment": payload.assessment})
    return {key: value for key, value in record.items() if key != "_id"} | {"indicator_id": record["_id"]}
