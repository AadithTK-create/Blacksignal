"""Regression coverage for MongoDB startup index compatibility."""

import asyncio
import unittest

from backend.app.main import _ensure_indexes


class RecordingCollection:
    def __init__(self) -> None:
        self.indexes: list[tuple[object, dict[str, object]]] = []
        self.available_indexes: dict[str, dict[str, object]] = {}
        self.dropped_indexes: list[str] = []

    async def index_information(self) -> dict[str, dict[str, object]]:
        return self.available_indexes

    async def drop_index(self, name: str) -> None:
        self.dropped_indexes.append(name)

    async def create_index(self, keys: object, **options: object) -> None:
        self.indexes.append((keys, options))


class RecordingDatabase:
    def __init__(self) -> None:
        self.collections: dict[str, RecordingCollection] = {}

    def __getitem__(self, collection_name: str) -> RecordingCollection:
        return self.collections.setdefault(collection_name, RecordingCollection())


class MongoIndexStartupRegressionTests(unittest.TestCase):
    # Regression: ISSUE-001 — startup unique index rejects legacy events missing indexed fields
    # Found by /qa on 2026-12-03
    # Report: .gstack/qa-reports/run-20261203T1548Z/qa-report-blacksignal-2026-12-03.md
    def test_event_source_unique_index_skips_incomplete_legacy_documents(self) -> None:
        database = RecordingDatabase()
        asyncio.run(_ensure_indexes(database))

        event_indexes = database.collections["events"].indexes
        source_keys = [("tenant_id", 1), ("source_event_id", 1)]
        source_index = next(
            (entry for entry in event_indexes if entry[0] == source_keys),
            None,
        )
        self.assertIsNotNone(source_index)
        assert source_index is not None
        keys, options = source_index
        self.assertEqual(keys, source_keys)
        self.assertIs(options.get("unique"), True)
        self.assertEqual(
            options.get("partialFilterExpression"),
            {
                "tenant_id": {"$type": "string"},
                "source_event_id": {"$type": "string"},
            },
        )

if __name__ == "__main__":
    unittest.main()
