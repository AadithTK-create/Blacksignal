"""Regression checks for retry ceilings and expired worker leases."""

import asyncio
import unittest
from typing import Any

from backend.app.services.event_worker import MAX_ATTEMPTS, _claim, _dead_letter_exhausted_leases


class FakeResult:
    def __init__(self, modified_count: int = 0) -> None:
        self.modified_count = modified_count


class FakeEvents:
    def __init__(self) -> None:
        self.claim_filter: dict[str, Any] | None = None
        self.claim_update: dict[str, Any] | None = None
        self.recovery_filter: dict[str, Any] | None = None
        self.recovery_update: dict[str, Any] | None = None

    async def find_one_and_update(self, query: dict[str, Any], update: dict[str, Any], **kwargs: Any) -> None:
        self.claim_filter = query
        self.claim_update = update
        return None

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> FakeResult:
        self.recovery_filter = query
        self.recovery_update = update
        return FakeResult(modified_count=2)


class FakeDatabase:
    def __init__(self) -> None:
        self.events = FakeEvents()


class EventWorkerRecoveryTests(unittest.TestCase):
    def test_claim_never_exceeds_maximum_attempts(self) -> None:
        database = FakeDatabase()
        asyncio.run(_claim(database))
        self.assertEqual(database.events.claim_filter["processing_attempts"], {"$lt": MAX_ATTEMPTS})
        self.assertEqual(database.events.claim_update["$inc"]["processing_attempts"], 1)

    def test_exhausted_expired_leases_move_to_dead_letter(self) -> None:
        database = FakeDatabase()
        moved = asyncio.run(_dead_letter_exhausted_leases(database))
        self.assertEqual(moved, 2)
        self.assertEqual(database.events.recovery_filter["processing_attempts"], {"$gte": MAX_ATTEMPTS})
        self.assertEqual(database.events.recovery_update["$set"]["processing_status"], "dead_letter")
        self.assertEqual(database.events.recovery_update["$set"]["processing_error"], "RetryLimitExceeded")
        self.assertIn("lease_id", database.events.recovery_update["$unset"])


if __name__ == "__main__":
    unittest.main()
