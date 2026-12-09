"""Regression check for removing the pre-tenancy global asset index."""

import asyncio
import unittest
from typing import Any

from backend.app.main import _ensure_indexes


class RecordingCollection:
    def __init__(self, indexes: dict[str, dict[str, object]] | None = None) -> None:
        self.existing_indexes = indexes or {}
        self.dropped_indexes: list[str] = []

    async def index_information(self) -> dict[str, dict[str, object]]:
        return self.existing_indexes

    async def drop_index(self, name: str) -> None:
        self.dropped_indexes.append(name)
        self.existing_indexes.pop(name, None)

    async def create_index(self, keys: object, **options: Any) -> None:
        return None


class RecordingDatabase:
    def __init__(self) -> None:
        self.collections = {
            "assets": RecordingCollection(
                {"hostname_1": {"key": [("hostname", 1)], "unique": True}}
            )
        }

    def __getitem__(self, name: str) -> RecordingCollection:
        return self.collections.setdefault(name, RecordingCollection())


class MongoAssetIndexRegressionTests(unittest.TestCase):
    # Regression: ISSUE-002 — legacy global hostname index rejects tenant demo asset upserts
    # Found by /qa on 2026-12-05
    # Report: .gstack/qa-reports/qa-report-blacksignal-2026-12-05.md
    def test_startup_drops_legacy_global_hostname_index(self) -> None:
        database = RecordingDatabase()

        asyncio.run(_ensure_indexes(database))

        self.assertEqual(database["assets"].dropped_indexes, ["hostname_1"])


if __name__ == "__main__":
    unittest.main()
