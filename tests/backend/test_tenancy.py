"""Regression checks for the tenant-scoped MongoDB access boundary."""

import asyncio
import unittest
from typing import Any

from backend.app.core.tenancy import TenantScopedCollection


class RecordingCollection:
    """Minimal collection double that exposes the exact operations sent downstream."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    async def find_one(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("find_one", args, kwargs))
        return {}

    async def insert_one(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("insert_one", args, kwargs))
        return {}

    async def update_one(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("update_one", args, kwargs))
        return {}

    async def replace_one(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("replace_one", args, kwargs))
        return {}

    def aggregate(self, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        self.calls.append(("aggregate", args, kwargs))
        return []


class TenantScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = RecordingCollection()
        self.collection = TenantScopedCollection(self.raw, "tenant-a")

    def test_read_query_cannot_override_the_tenant_predicate(self) -> None:
        asyncio.run(self.collection.find_one({"$or": [{"tenant_id": "tenant-b"}, {"name": "host"}]}))
        query = self.raw.calls[0][1][0]
        self.assertEqual(query["$and"][0], {"tenant_id": "tenant-a"})
        self.assertEqual(query["$and"][1]["$or"][0]["tenant_id"], "tenant-b")

    def test_insert_and_replacement_force_the_current_tenant(self) -> None:
        asyncio.run(self.collection.insert_one({"_id": "record", "tenant_id": "tenant-b"}))
        asyncio.run(
            self.collection.replace_one(
                {"_id": "record"}, {"_id": "record", "tenant_id": "tenant-b", "name": "host"}
            )
        )
        inserted = self.raw.calls[0][1][0]
        replacement = self.raw.calls[1][1][1]
        self.assertEqual(inserted["tenant_id"], "tenant-a")
        self.assertEqual(replacement["tenant_id"], "tenant-a")

    def test_operator_update_cannot_change_tenant_ownership(self) -> None:
        asyncio.run(
            self.collection.update_one(
                {"_id": "record"},
                {"$set": {"name": "host", "tenant_id": "tenant-b"}, "$unset": {"tenant_id": ""}},
            )
        )
        update = self.raw.calls[0][1][1]
        self.assertEqual(update["$set"]["tenant_id"], "tenant-a")
        self.assertNotIn("tenant_id", update["$unset"])

    def test_upsert_update_does_not_target_tenant_in_two_operators(self) -> None:
        asyncio.run(
            self.collection.update_one(
                {"_id": "record"},
                {"$set": {"enabled": False}, "$setOnInsert": {"created_at": "now"}, "$inc": {"version": 1}},
                upsert=True,
            )
        )
        update = self.raw.calls[0][1][1]
        self.assertEqual(update["$set"]["tenant_id"], "tenant-a")
        self.assertNotIn("tenant_id", update["$setOnInsert"])

    def test_aggregation_injects_scope_and_rejects_cross_collection_stages(self) -> None:
        self.collection.aggregate([{"$group": {"_id": "$hostname", "count": {"$sum": 1}}}])
        pipeline = self.raw.calls[0][1][0]
        self.assertEqual(pipeline[0], {"$match": {"tenant_id": "tenant-a"}})
        with self.assertRaisesRegex(ValueError, "tenant-aware repository"):
            self.collection.aggregate([{"$facet": {"external": [{"$lookup": {"from": "users"}}]}}])


if __name__ == "__main__":
    unittest.main()
