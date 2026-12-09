"""Password hashing and signed access-token helpers using the Python standard library."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from fastapi import HTTPException, status

from backend.app.core.config import get_settings

_PASSWORD_ITERATIONS = 310_000


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 and a unique random salt."""

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PASSWORD_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        _PASSWORD_ITERATIONS,
        _b64encode(salt),
        _b64encode(digest),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password hash without leaking comparison timing."""

    try:
        algorithm, iterations, salt, expected = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), _b64decode(salt), int(iterations)
        )
        return hmac.compare_digest(actual, _b64decode(expected))
    except (ValueError, TypeError):
        return False


def create_access_token(
    subject: str,
    role: str,
    token_version: int = 0,
    tenant_id: str = "default",
) -> str:
    """Create a short-lived HS256 JWT, rejecting missing or weak signing secrets."""

    settings = get_settings()
    secret = settings.jwt_secret.get_secret_value()
    if len(secret) < 32:
        raise RuntimeError("BLACKSIGNAL_JWT_SECRET must contain at least 32 characters")
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "role": role,
        "ver": token_version,
        "tid": tenant_id,
        "iat": now,
        "exp": now + settings.jwt_expire_minutes * 60,
    }
    signing_input = f"{_json_segment(header)}.{_json_segment(payload)}"
    signature = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64encode(signature)}"


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate an HS256 JWT and return its claims or raise 401."""

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    secret = get_settings().jwt_secret.get_secret_value()
    if len(secret) < 32:
        raise RuntimeError("BLACKSIGNAL_JWT_SECRET must contain at least 32 characters")
    try:
        header_part, payload_part, signature_part = token.split(".")
        signing_input = f"{header_part}.{payload_part}"
        expected = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64decode(signature_part)):
            raise unauthorized
        header = json.loads(_b64decode(header_part))
        claims = json.loads(_b64decode(payload_part))
        if header.get("alg") != "HS256" or int(claims["exp"]) <= int(time.time()):
            raise unauthorized
        if not claims.get("sub") or not claims.get("tid") or claims.get("role") not in {
            "admin", "analyst", "readonly"
        }:
            raise unauthorized
        return claims
    except HTTPException:
        raise
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise unauthorized from None


def _json_segment(value: dict[str, Any]) -> str:
    return _b64encode(json.dumps(value, separators=(",", ":")).encode())


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _b64decode(value: str) -> bytes:
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _b64encode(decoded) != value:
        raise ValueError("Non-canonical base64url segment")
    return decoded
