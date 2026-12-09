"""Append-only application audit event helper."""

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


async def write_audit(
    database: Any,
    actor: str,
    action: str,
    target_type: str,
    target_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Persist a bounded audit record without secrets or request bodies."""

    safe_metadata = {
        str(key)[:64]: str(value)[:256]
        for key, value in (metadata or {}).items()
        if key.lower() not in {"password", "password_hash", "token", "secret", "api_key"}
    }
    await database.audit_logs.insert_one(
        {
            "_id": str(uuid4()),
            "actor": actor[:128],
            "action": action[:100],
            "target_type": target_type[:80],
            "target_id": target_id[:128] if target_id else None,
            "metadata": safe_metadata,
            "timestamp": datetime.now(timezone.utc),
        }
    )
