"""MongoDB-backed fixed-window limits shared by all API processes."""

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Any

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError
from fastapi import HTTPException

from backend.app.core.config import get_settings


async def allow_attempt(
    database: Any,
    key: str,
    limit: int = 10,
    window_seconds: int = 300,
    tenant_id: str | None = None,
) -> bool:
    """Atomically allow attempts within a fixed window across API workers.

    The identifying key is HMACed before persistence so raw usernames and IP addresses
    are not copied into the rate-limit collection. A MongoDB outage fails closed.
    """

    if limit < 1 or window_seconds < 1:
        raise ValueError("Rate-limit values must be positive")

    settings = get_settings()
    secret = settings.jwt_secret.get_secret_value()
    if len(secret) < 32:
        # Development-only fallback. Production configuration rejects this condition.
        secret = "blacksignal-development-rate-limit-key"
    database_tenant = getattr(database, "tenant_id", None)
    tenant_namespace = tenant_id or (database_tenant if isinstance(database_tenant, str) else "")
    key_digest = hmac.new(
        secret.encode(), f"{tenant_namespace}:{key}".encode(), hashlib.sha256
    ).hexdigest()

    now = datetime.now(timezone.utc)
    window_start = int(now.timestamp()) // window_seconds * window_seconds
    bucket_id = f"{key_digest}:{window_seconds}:{window_start}"
    expires_at = datetime.fromtimestamp(window_start + window_seconds * 2, timezone.utc)
    update = {
        "$inc": {"count": 1},
        "$setOnInsert": {
            "expires_at": expires_at,
            **({"tenant_id": tenant_namespace} if tenant_namespace else {}),
        },
    }
    try:
        try:
            bucket = await database.rate_limits.find_one_and_update(
                {"_id": bucket_id},
                update,
                upsert=True,
                return_document=ReturnDocument.AFTER,
            )
        except DuplicateKeyError:
            # A concurrent first request may win the upsert for this same bucket.
            bucket = await database.rate_limits.find_one_and_update(
                {"_id": bucket_id},
                {"$inc": {"count": 1}},
                return_document=ReturnDocument.AFTER,
            )
    except PyMongoError:
        raise HTTPException(status_code=503, detail="Rate-limit service is unavailable") from None

    return bool(bucket and bucket.get("count", limit + 1) <= limit)
