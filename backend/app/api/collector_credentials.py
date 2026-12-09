"""Tenant-admin management of individually scoped collector credentials."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.dependencies import get_database, require_permission
from backend.app.schemas.domain import CollectorCredentialIn
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/collector-credentials", tags=["collector credentials"])
ROTATION_OVERLAP = timedelta(hours=1)


@router.get("")
async def list_collector_credentials(
    user: dict[str, Any] = Depends(require_permission("collector_credentials:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """List only metadata for credentials owned by the authenticated organization."""

    rows = await database.collector_credentials.find(
        {"tenant_id": user["tenant_id"]},
        {"key_hash": 0, "previous_key_hash": 0},
    ).sort("created_at", -1).limit(200).to_list(length=200)
    items = [
        {
            key: value
            for key, value in row.items()
            if key not in {"_id", "key_hash", "previous_key_hash"}
        }
        | {"credential_id": row["_id"]}
        for row in rows
    ]
    return {"items": items, "total": len(items)}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_collector_credential(
    payload: CollectorCredentialIn,
    user: dict[str, Any] = Depends(require_permission("collector_credentials:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Create a tenant-bound key and reveal its plaintext only in this response."""

    secret = secrets.token_urlsafe(48)
    credential_id = str(uuid4())
    now = datetime.now(timezone.utc)
    await database.collector_credentials.insert_one(
        {
            "_id": credential_id,
            "tenant_id": user["tenant_id"],
            "label": payload.label,
            "key_hash": hashlib.sha256(secret.encode()).hexdigest(),
            "active": True,
            "created_by": user["username"],
            "created_at": now,
            "last_used_at": None,
            "revoked_at": None,
        }
    )
    await write_audit(
        database,
        user["username"],
        "collector_credential_created",
        "collector_credential",
        credential_id,
        {"label": payload.label},
    )
    return {
        "credential_id": credential_id,
        "label": payload.label,
        "credential": secret,
        "created_at": now,
        "notice": "Copy this key now. It cannot be retrieved again.",
    }


@router.post("/{credential_id}/rotate")
async def rotate_collector_credential(
    credential_id: str,
    user: dict[str, Any] = Depends(require_permission("collector_credentials:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Atomically replace a tenant-bound key and allow a one-hour migration overlap."""

    current = await database.collector_credentials.find_one(
        {"_id": credential_id, "tenant_id": user["tenant_id"], "active": True}
    )
    if current is None:
        raise HTTPException(status_code=404, detail="Active collector credential not found")

    now = datetime.now(timezone.utc)
    secret = secrets.token_urlsafe(48)
    new_hash = hashlib.sha256(secret.encode()).hexdigest()
    previous_valid_until = now + ROTATION_OVERLAP
    result = await database.collector_credentials.update_one(
        {
            "_id": credential_id,
            "tenant_id": user["tenant_id"],
            "active": True,
            "key_hash": current["key_hash"],
        },
        {
            "$set": {
                "key_hash": new_hash,
                "previous_key_hash": current["key_hash"],
                "previous_valid_until": previous_valid_until,
                "rotated_at": now,
                "rotated_by": user["username"],
            }
        },
    )
    if not result.matched_count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Collector credential changed; refresh and try again",
        )

    await write_audit(
        database,
        user["username"],
        "collector_credential_rotated",
        "collector_credential",
        credential_id,
        {"label": current["label"], "previous_key_valid_until": previous_valid_until},
    )
    return {
        "credential_id": credential_id,
        "label": current["label"],
        "credential": secret,
        "previous_key_valid_until": previous_valid_until,
        "notice": "Copy this new key now. The previous key stops working after the overlap period.",
    }


@router.delete("/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_collector_credential(
    credential_id: str,
    user: dict[str, Any] = Depends(require_permission("collector_credentials:manage")),
    database: Any = Depends(get_database),
) -> None:
    """Revoke a key within the current organization; keep its audit metadata."""

    now = datetime.now(timezone.utc)
    result = await database.collector_credentials.update_one(
        {"_id": credential_id, "tenant_id": user["tenant_id"], "active": True},
        {"$set": {"active": False, "revoked_at": now, "revoked_by": user["username"]}},
    )
    if not result.matched_count:
        raise HTTPException(status_code=404, detail="Active collector credential not found")
    await write_audit(
        database,
        user["username"],
        "collector_credential_revoked",
        "collector_credential",
        credential_id,
    )
