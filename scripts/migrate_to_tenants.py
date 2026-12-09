"""Assign existing single-organization data to the default organization.

Run without --apply to review the planned row counts. Use --apply only after backing
up MongoDB. This migration does not merge or rewrite records already tenant-tagged.
"""

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys

from pymongo import AsyncMongoClient, UpdateOne
from pymongo.errors import PyMongoError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.core.config import get_settings

_COLLECTIONS = (
    "users",
    "assets",
    "events",
    "alerts",
    "incidents",
    "audit_logs",
    "collectors",
    "threat_indicators",
    "rate_limits",
    "collector_credentials",
)
_OLD_UNIQUE_INDEXES = {
    "users": "username",
    "assets": "hostname",
    "alerts": "dedupe_key",
}


async def migrate(apply: bool) -> None:
    settings = get_settings()
    client = AsyncMongoClient(settings.mongodb_uri.get_secret_value(), serverSelectionTimeoutMS=5000)
    try:
        await client.admin.command({"ping": 1})
        database = client[settings.mongodb_database]
        print(f"Database: {settings.mongodb_database}")
        for name in _COLLECTIONS:
            collection = database[name]
            count = await collection.count_documents({"tenant_id": {"$exists": False}})
            print(f"{name}: {count} records will be assigned to tenant 'default'")
        missing_source_ids = await database.events.count_documents(
            {"$or": [{"source_event_id": {"$exists": False}}, {"source_event_id": None}]}
        )
        print(f"events: {missing_source_ids} legacy source IDs will be backfilled for retry deduplication")
        obsolete: list[tuple[str, str]] = []
        for collection_name, field in _OLD_UNIQUE_INDEXES.items():
            indexes = await database[collection_name].index_information()
            for index_name, definition in indexes.items():
                keys = list(definition.get("key", {}).items())
                if definition.get("unique") and keys == [(field, 1)]:
                    obsolete.append((collection_name, index_name))
        for collection_name, index_name in obsolete:
            print(f"Obsolete single-field unique index to remove: {collection_name}.{index_name}")

        if not apply:
            print("Dry run only. Back up MongoDB, then rerun with --apply to make these changes.")
            return

        now = datetime.now(timezone.utc)
        await database.organizations.update_one(
            {"_id": "default"},
            {"$setOnInsert": {"_id": "default", "slug": "default", "name": "Default organization", "active": True, "created_at": now}},
            upsert=True,
        )
        for name in _COLLECTIONS:
            result = await database[name].update_many(
                {"tenant_id": {"$exists": False}}, {"$set": {"tenant_id": "default"}}
            )
            print(f"{name}: assigned tenant to {result.modified_count} records")
        legacy_events = await database.events.update_many(
            {"processing_status": {"$exists": False}},
            {"$set": {"processing_status": "complete", "processing_attempts": 1, "processed_at": now, "schema_version": 1}},
        )
        print(f"events: marked {legacy_events.modified_count} previously processed records complete")
        versioned_events = await database.events.update_many(
            {"schema_version": {"$exists": False}}, {"$set": {"schema_version": 1}}
        )
        print(f"events: assigned schema version 1 to {versioned_events.modified_count} existing records")
        event_updates: list[UpdateOne] = []
        async for event in database.events.find(
            {"$or": [{"source_event_id": {"$exists": False}}, {"source_event_id": None}]},
            {"_id": 1},
        ):
            event_updates.append(
                UpdateOne(
                    {"_id": event["_id"]},
                    {"$set": {"source_event_id": str(event["_id"])}},
                )
            )
            if len(event_updates) == 1000:
                await database.events.bulk_write(event_updates, ordered=False)
                event_updates.clear()
        if event_updates:
            await database.events.bulk_write(event_updates, ordered=False)
        print(f"events: backfilled {missing_source_ids} legacy source IDs")
        indicator_collection = database.threat_indicators
        async for indicator in indicator_collection.find({}):
            tenant_id = indicator.get("tenant_id", "default")
            indicator_id = hashlib.sha256(
                f"{tenant_id}:{indicator.get('indicator_type', '')}:{indicator.get('value', '')}".encode()
            ).hexdigest()
            if indicator.get("_id") == indicator_id:
                continue
            replacement = {**indicator, "_id": indicator_id, "tenant_id": tenant_id}
            await indicator_collection.replace_one(
                {"_id": indicator_id, "tenant_id": tenant_id}, replacement, upsert=True
            )
            await indicator_collection.delete_one(
                {"_id": indicator["_id"], "tenant_id": tenant_id}
            )
        print("Threat-indicator IDs are now organization-specific.")
        for collection_name, index_name in obsolete:
            await database[collection_name].drop_index(index_name)
            print(f"Removed obsolete index {collection_name}.{index_name}")
        print("Migration complete. Restart the API to create tenant-scoped indexes.")
    except PyMongoError as exc:
        raise SystemExit(f"Tenant migration failed ({type(exc).__name__}). Check MongoDB connectivity.") from None
    finally:
        await client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="apply the migration after reviewing the dry run")
    arguments = parser.parse_args()
    asyncio.run(migrate(arguments.apply))
