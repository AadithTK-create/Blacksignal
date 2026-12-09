"""Analyst authentication and administrator-managed account endpoints."""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from backend.app.core.dependencies import get_current_user, get_database, get_raw_database, require_permission
from backend.app.core.config import get_settings
from backend.app.core.rate_limit import allow_attempt
from backend.app.core.security import create_access_token, hash_password, verify_password
from backend.app.schemas.domain import LoginIn, UserCreate, UserStatusUpdate
from backend.app.services.audit import write_audit
from backend.app.core.tenancy import TenantScopedDatabase

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
_ADMIN_LIFECYCLE_LOCK_SECONDS = 60
_OIDC_CLIENT: Any | None = None


def _oidc_client() -> Any:
    """Build and cache Authlib's discovery-backed OIDC client when configured."""

    global _OIDC_CLIENT
    settings = get_settings()
    if not settings.oidc_enabled:
        raise HTTPException(status_code=404, detail="Organization SSO is not configured")
    if _OIDC_CLIENT is None:
        from authlib.integrations.starlette_client import OAuth

        oauth = OAuth()
        registration: dict[str, Any] = {
            "name": "blacksignal",
            "client_id": settings.oidc_client_id,
            "client_secret": settings.oidc_client_secret.get_secret_value(),
            "server_metadata_url": settings.oidc_discovery_url,
            "client_kwargs": {
                "scope": "openid email profile",
                "code_challenge_method": "S256",
            },
        }
        if settings.oidc_issuer.strip():
            registration["issuer"] = settings.oidc_issuer.strip()
        oauth.register(**registration)
        _OIDC_CLIENT = oauth.create_client("blacksignal")
    return _OIDC_CLIENT


def _set_access_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="blacksignal_access",
        value=token,
        max_age=settings.jwt_expire_minutes * 60,
        httponly=True,
        secure=settings.is_production,
        samesite="strict",
        path="/",
    )


async def _acquire_admin_lifecycle_lock(database: Any, tenant_id: str) -> tuple[str, str]:
    """Serialize account-status changes so concurrent requests cannot remove every admin."""

    now = datetime.now(timezone.utc)
    lock_id = f"admin-account-lifecycle:{tenant_id}"
    lease_token = str(uuid4())
    try:
        await database.admin_lifecycle_locks.update_one(
            {"_id": lock_id},
            {"$setOnInsert": {"created_at": now}},
            upsert=True,
        )
    except DuplicateKeyError:
        # Another request initialized this tenant's one-per-tenant lock document.
        pass
    lock = await database.admin_lifecycle_locks.find_one_and_update(
        {
            "_id": lock_id,
            "$or": [
                {"lease_until": {"$lte": now}},
                {"lease_until": {"$exists": False}},
            ],
        },
        {
            "$set": {
                "lease_token": lease_token,
                "lease_until": now + timedelta(seconds=_ADMIN_LIFECYCLE_LOCK_SECONDS),
            }
        },
        return_document=ReturnDocument.AFTER,
    )
    if lock is None:
        raise HTTPException(status_code=409, detail="Another account-status change is in progress")
    return lock_id, lease_token


async def _release_admin_lifecycle_lock(database: Any, lock_id: str, lease_token: str) -> None:
    await database.admin_lifecycle_locks.update_one(
        {"_id": lock_id, "lease_token": lease_token},
        {"$unset": {"lease_token": "", "lease_until": ""}},
    )


@router.post("/login")
async def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    database: Any = Depends(get_raw_database),
) -> dict[str, Any]:
    """Authenticate a user and issue a short-lived bearer token."""

    if get_settings().auth_mode == "oidc":
        raise HTTPException(status_code=403, detail="Use organization SSO to sign in")

    client_host = request.client.host if request.client else "unknown"
    username_key = payload.username.strip().lower()
    organization = await database.organizations.find_one(
        {"slug": payload.organization_slug, "active": True}, {"_id": 1, "slug": 1}
    )
    tenant_id = organization["_id"] if organization else payload.organization_slug
    if (
        not await allow_attempt(database, f"login-ip:{client_host}")
        or not await allow_attempt(
            database, f"login-user:{username_key}", limit=15, tenant_id=tenant_id
        )
    ):
        raise HTTPException(status_code=429, detail="Too many login attempts; try again later")

    if organization is None:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    tenant_database = TenantScopedDatabase(database, tenant_id)
    user = await tenant_database.users.find_one({"username": username_key, "active": True})
    if user is None or not verify_password(payload.password, user.get("password_hash", "")):
        await write_audit(
            tenant_database,
            payload.username[:64] or "unknown",
            "login_failed",
            "user",
            metadata={"source_ip": client_host},
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")

    now = datetime.now(timezone.utc)
    await tenant_database.users.update_one({"_id": user["_id"]}, {"$set": {"last_login": now}})
    await write_audit(tenant_database, user["username"], "login_succeeded", "user", user["_id"])
    token = create_access_token(
        user["_id"], user["role"], user.get("token_version", 0), tenant_id=tenant_id
    )
    _set_access_cookie(response, token)
    return {
        "token_type": "bearer",
        "expires_in": get_settings().jwt_expire_minutes * 60,
        "user": {
            "id": user["_id"],
            "username": user["username"],
            "role": user["role"],
            "organization_slug": organization["slug"],
        },
    }


@router.get("/methods")
async def authentication_methods() -> dict[str, Any]:
    """Return public sign-in options without disclosing provider credentials."""

    settings = get_settings()
    return {
        "local_enabled": settings.auth_mode != "oidc",
        "oidc_enabled": settings.oidc_enabled,
        "oidc_start_url": "/api/v1/auth/sso/start" if settings.oidc_enabled else None,
    }


@router.get("/sso/start", include_in_schema=False)
async def start_sso(request: Request) -> Response:
    """Start an OIDC authorization-code flow with state and nonce protection."""

    if not get_settings().oidc_enabled:
        raise HTTPException(status_code=404, detail="Organization SSO is not configured")
    return await _oidc_client().authorize_redirect(
        request, get_settings().oidc_callback_url
    )


@router.get("/sso/callback", include_in_schema=False)
async def finish_sso(
    request: Request,
    database: Any = Depends(get_raw_database),
) -> Response:
    """Validate the OIDC response and sign in a pre-provisioned verified user."""

    settings = get_settings()
    if not settings.oidc_enabled:
        raise HTTPException(status_code=404, detail="Organization SSO is not configured")
    frontend_origin = settings.allowed_origins[0].rstrip("/")
    try:
        token = await _oidc_client().authorize_access_token(request)
        claims = token.get("userinfo")
        if claims is None:
            raise ValueError("ID token user claims are missing")
        subject = claims.get("sub")
        email = claims.get("email")
        if (
            not isinstance(subject, str)
            or not subject
            or not isinstance(email, str)
            or claims.get("email_verified") is not True
        ):
            raise ValueError("Provider did not return a verified identity")
        email = email.strip().lower()
        if not email:
            raise ValueError("Provider did not return a verified email")
    except Exception as exc:
        request.session.clear()
        logger.warning("OIDC callback rejected (%s)", type(exc).__name__)
        return RedirectResponse(f"{frontend_origin}/login?sso_error=1", status_code=303)

    organization = await database.organizations.find_one(
        {"slug": settings.oidc_organization_slug, "active": True},
        {"_id": 1, "slug": 1},
    )
    if organization is None:
        request.session.clear()
        return RedirectResponse(f"{frontend_origin}/login?sso_error=1", status_code=303)

    tenant_database = TenantScopedDatabase(database, organization["_id"])
    user = await tenant_database.users.find_one(
        {"oidc_subject": subject, "active": True},
        {"password_hash": 0},
    )
    if user is None:
        user = await tenant_database.users.find_one(
            {
                "email": email,
                "active": True,
                "$or": [{"oidc_subject": {"$exists": False}}, {"oidc_subject": None}],
            },
            {"password_hash": 0},
        )
        if user is None:
            request.session.clear()
            return RedirectResponse(f"{frontend_origin}/login?sso_error=1", status_code=303)
        try:
            linked = await tenant_database.users.update_one(
                {
                    "_id": user["_id"],
                    "email": email,
                    "$or": [{"oidc_subject": {"$exists": False}}, {"oidc_subject": None}],
                },
                {"$set": {"oidc_subject": subject}},
            )
        except DuplicateKeyError:
            linked = None
        if linked is None or not linked.matched_count:
            request.session.clear()
            return RedirectResponse(f"{frontend_origin}/login?sso_error=1", status_code=303)

    now = datetime.now(timezone.utc)
    await tenant_database.users.update_one({"_id": user["_id"]}, {"$set": {"last_login": now}})
    await write_audit(tenant_database, user["username"], "oidc_login_succeeded", "user", user["_id"])
    access_token = create_access_token(
        user["_id"], user["role"], user.get("token_version", 0), tenant_id=organization["_id"]
    )
    request.session.clear()
    response = RedirectResponse(f"{frontend_origin}/", status_code=303)
    _set_access_cookie(response, access_token)
    return response


@router.get("/me")
async def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    """Return the authenticated analyst's public profile."""

    return {
        "id": user["_id"],
        "username": user["username"],
        "role": user["role"],
        "organization_slug": user["tenant_id"],
    }


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response,
    user: dict[str, Any] = Depends(get_current_user),
    database: Any = Depends(get_database),
) -> None:
    """Revoke all outstanding tokens for the current account."""

    await database.users.update_one({"_id": user["_id"]}, {"$inc": {"token_version": 1}})
    await write_audit(database, user["username"], "logout", "user", user["_id"])
    response.delete_cookie("blacksignal_access", path="/", httponly=True, samesite="strict")


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    user: dict[str, Any] = Depends(require_permission("users:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Create a non-publicly-registerable analyst account."""

    username = payload.username.lower()
    if await database.users.find_one({"username": username}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Username already exists")
    if payload.email and await database.users.find_one({"email": payload.email}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Email already exists in this organization")
    user_id = str(uuid4())
    try:
        await database.users.insert_one(
            {
                "_id": user_id,
                "username": username,
                "password_hash": hash_password(payload.password),
                "role": payload.role,
                "active": True,
                "token_version": 0,
                "created_at": datetime.now(timezone.utc),
                **({"email": payload.email} if payload.email else {}),
            }
        )
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Username or email already exists in this organization") from None
    await write_audit(
        database,
        user["username"],
        "user_created",
        "user",
        user_id,
        {"role": payload.role},
    )
    return {"id": user_id, "username": username, "role": payload.role, "email": payload.email}


@router.get("/users")
async def list_users(
    _: dict[str, Any] = Depends(require_permission("users:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """List account metadata for administrators without exposing password hashes."""

    rows = await database.users.find(
        {}, {"username": 1, "email": 1, "role": 1, "active": 1, "created_at": 1, "last_login": 1}
    ).sort("username", 1).limit(500).to_list(length=500)
    items = [
        {key: value for key, value in item.items() if key != "_id"} | {"id": item["_id"]}
        for item in rows
    ]
    return {"items": items, "total": len(items)}


@router.patch("/users/{user_id}/status")
async def update_user_status(
    user_id: str,
    payload: UserStatusUpdate,
    user: dict[str, Any] = Depends(require_permission("users:manage")),
    database: Any = Depends(get_database),
) -> dict[str, Any]:
    """Activate or deactivate an account, immediately invalidating its sessions."""

    lock_id, lease_token = await _acquire_admin_lifecycle_lock(database, user["tenant_id"])
    try:
        target = await database.users.find_one(
            {"_id": user_id},
            {"username": 1, "role": 1, "active": 1},
        )
        if target is None:
            raise HTTPException(status_code=404, detail="User not found")
        current_active = target.get("active", True)
        if current_active == payload.active:
            return {"id": user_id, "active": current_active}
        if user_id == user["_id"] and not payload.active:
            raise HTTPException(status_code=409, detail="You cannot deactivate your own account")
        if target.get("role") == "admin" and current_active and not payload.active:
            active_admins = await database.users.count_documents(
                {"role": "admin", "active": True}
            )
            if active_admins <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="The organization must keep at least one active administrator",
                )

        now = datetime.now(timezone.utc)
        result = await database.users.update_one(
            {"_id": user_id, "active": current_active, "role": target.get("role")},
            {
                "$set": {
                    "active": payload.active,
                    "updated_at": now,
                    "status_changed_by": user["username"],
                },
                "$inc": {"token_version": 1},
            },
        )
        if not result.matched_count:
            raise HTTPException(status_code=409, detail="User status changed; refresh and try again")
        await write_audit(
            database,
            user["username"],
            "user_activated" if payload.active else "user_deactivated",
            "user",
            user_id,
            {"role": target.get("role", "unknown")},
        )
        return {"id": user_id, "active": payload.active}
    finally:
        await _release_admin_lifecycle_lock(database, lock_id, lease_token)
