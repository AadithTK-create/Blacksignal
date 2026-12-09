"""Create the first BLACKSIGNAL administrator without a public signup endpoint."""

import asyncio
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
import sys
from uuid import uuid4

from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError

# Keep the documented `python scripts\create_admin.py` command importable from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.core.config import get_settings
from backend.app.core.security import hash_password


async def main() -> None:
    settings = get_settings()
    if len(settings.jwt_secret.get_secret_value()) < 32:
        raise SystemExit("Set BLACKSIGNAL_JWT_SECRET in .env to a random value of at least 32 characters first.")

    username = input("Administrator username: ").strip().lower()
    if len(username) < 3:
        raise SystemExit("Username must contain at least 3 characters.")
    password = getpass("Administrator password (12+ characters): ")
    confirmation = getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    if len(password) < 12:
        raise SystemExit("Password must contain at least 12 characters.")

    client = AsyncMongoClient(
        settings.mongodb_uri.get_secret_value(),
        serverSelectionTimeoutMS=3000,
    )
    try:
        database = client[settings.mongodb_database]
        await client.admin.command({"ping": 1})
        await database.organizations.update_one(
            {"_id": "default"},
            {"$setOnInsert": {"_id": "default", "slug": "default", "name": "Default organization", "active": True, "created_at": datetime.now(timezone.utc)}},
            upsert=True,
        )
        await database.users.create_index([("tenant_id", 1), ("username", 1)], unique=True)
        if await database.users.find_one({"tenant_id": "default", "role": "admin"}, {"_id": 1}):
            raise SystemExit("A default-organization administrator already exists; use the authenticated user management API.")
        await database.users.insert_one(
            {
                "_id": str(uuid4()),
                "tenant_id": "default",
                "username": username,
                "password_hash": hash_password(password),
                "role": "admin",
                "active": True,
                "token_version": 0,
                "created_at": datetime.now(timezone.utc),
            }
        )
        print(f"Administrator account '{username}' created.")
    except PyMongoError as exc:
        raise SystemExit(f"Could not create the administrator ({type(exc).__name__}). Check MongoDB status.") from None
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
