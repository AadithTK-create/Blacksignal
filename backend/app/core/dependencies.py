"""Request dependencies for MongoDB access and authenticated analyst identities."""

from collections.abc import Callable
import hashlib
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.core.security import decode_access_token
from backend.app.core.tenancy import TenantScopedDatabase, get_collector_tenant_id

_bearer = HTTPBearer(auto_error=False)


def get_raw_database(request: Request) -> Any:
    """Return the raw database for narrowly scoped login/provisioning flows."""

    database = getattr(request.app.state, "mongo_database", None)
    if database is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return database


async def get_database(request: Request) -> Any:
    """Resolve a verified session or collector credential into tenant-scoped access."""

    raw_database = get_raw_database(request)
    authorization = request.headers.get("Authorization", "")
    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else None
    token = token or request.cookies.get("blacksignal_access")

    if token:
        claims = decode_access_token(token)
        tenant_id = claims.get("tid")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise HTTPException(status_code=401, detail="Invalid or expired access token")
    else:
        collector_key = request.headers.get("X-Collector-Key")
        if not collector_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        tenant_id = await get_collector_tenant_id(raw_database, collector_key)
        request.state.collector_tenant_id = tenant_id
        request.state.collector_key_hash = hashlib.sha256(collector_key.encode()).hexdigest()

    organization = await raw_database.organizations.find_one(
        {"_id": tenant_id, "active": True}, {"_id": 1}
    )
    if organization is None:
        raise HTTPException(status_code=401, detail="Invalid or inactive organization")

    request.state.tenant_id = tenant_id
    return TenantScopedDatabase(raw_database, tenant_id)


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Validate bearer token and require a currently active account."""

    token = credentials.credentials if credentials else request.cookies.get("blacksignal_access")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims = decode_access_token(token)
    user = await database.users.find_one(
        {"_id": claims["sub"], "active": True},
        {"password_hash": 0},
    )
    if (
        user is None
        or user.get("tenant_id") != claims.get("tid")
        or user.get("role") != claims.get("role")
        or user.get("token_version", 0) != claims.get("ver", 0)
    ):
        raise HTTPException(status_code=401, detail="Invalid or expired access token")
    return user


ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset(
        {
            "dashboard:read", "events:read", "events:retry", "alerts:read", "alerts:manage",
            "incidents:read", "incidents:manage", "assets:read", "assets:write", "assets:delete",
            "users:manage", "collector_credentials:manage", "detections:read", "threat_intelligence:read",
            "threat_intelligence:write", "reports:read", "reports:generate", "audit:read", "assistant:use",
            "assistant:status", "demo:import", "detections:manage",
        }
    ),
    "analyst": frozenset(
        {
            "dashboard:read", "events:read", "alerts:read", "alerts:manage", "incidents:read",
            "incidents:manage", "assets:read", "assets:write", "detections:read",
            "threat_intelligence:read", "threat_intelligence:write", "reports:read",
            "reports:generate", "audit:read", "assistant:use", "assistant:status",
        }
    ),
    "readonly": frozenset(
        {
            "dashboard:read", "events:read", "alerts:read", "incidents:read", "assets:read",
            "detections:read", "threat_intelligence:read", "reports:read", "audit:read", "assistant:status",
        }
    ),
}


def has_permission(user: dict[str, Any], permission: str) -> bool:
    """Return whether the user's current role grants a named application permission."""
    return permission in ROLE_PERMISSIONS.get(user.get("role", ""), frozenset())


def require_permission(permission: str) -> Callable[..., Any]:
    """Build an endpoint dependency for one centrally defined application permission."""
    if not any(permission in permissions for permissions in ROLE_PERMISSIONS.values()):
        raise ValueError(f"Unknown application permission: {permission}")

    async def check_permission(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if not has_permission(user, permission):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return check_permission
