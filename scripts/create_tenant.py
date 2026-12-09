"""Provision an organization and its first administrator from the local CLI."""

import asyncio
import re
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
import sys
from uuid import uuid4

from pymongo import AsyncMongoClient
from pymongo.errors import DuplicateKeyError, PyMongoError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.core.config import get_settings
from backend.app.core.security import hash_password


async def main() -> None:
    settings = get_settings()
    slug = input("Organization slug (lowercase letters, numbers, hyphens): ").strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", slug):
        raise SystemExit("Organization slug is invalid.")
    name = input("Organization display name: ").strip()
    if not name or len(name) > 120:
        raise SystemExit("Organization name must contain 1–120 characters.")
    username = input("Administrator username: ").strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise SystemExit("Username must contain 3–64 letters, numbers, dots, underscores, or hyphens.")
    password = getpass("Administrator password (12+ characters): ")
    if password != getpass("Confirm password: "):
        raise SystemExit("Passwords do not match.")
    if len(password) < 12:
        raise SystemExit("Password must contain at least 12 characters.")

    client = AsyncMongoClient(settings.mongodb_uri.get_secret_value(), serverSelectionTimeoutMS=5000)
    try:
        await client.admin.command({"ping": 1})
        database = client[settings.mongodb_database]
        await database.organizations.create_index("slug", unique=True)
        await database.users.create_index([("tenant_id", 1), ("username", 1)], unique=True)
        now = datetime.now(timezone.utc)
        await database.organizations.insert_one(
            {"_id": slug, "slug": slug, "name": name, "active": True, "created_at": now}
        )
        await database.users.insert_one(
            {
                "_id": str(uuid4()),
                "tenant_id": slug,
                "username": username,
                "password_hash": hash_password(password),
                "role": "admin",
                "active": True,
                "token_version": 0,
                "created_at": now,
            }
        )
        print(f"Organization '{slug}' and its administrator were created.")
    except DuplicateKeyError:
        raise SystemExit("That organization slug or tenant administrator already exists.") from None
    except PyMongoError as exc:
        raise SystemExit(f"Organization provisioning failed ({type(exc).__name__}). Check MongoDB connectivity.") from None
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
