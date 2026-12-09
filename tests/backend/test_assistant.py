"""Check the opt-in assistant boundary without making provider requests."""

import asyncio
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from backend.app.core.config import get_settings
from backend.app.services.assistant import _response_text, minimize_incident_evidence, request_incident_advice


class AssistantBoundaryTests(unittest.TestCase):
    def tearDown(self) -> None:
        get_settings.cache_clear()

    def test_evidence_projection_excludes_raw_logs_and_direct_identifiers(self) -> None:
        incident = {
            "title": "Private host name",
            "affected_assets": ["private-host"],
            "affected_users": ["private-user"],
            "investigation_notes": [{"content": "secret note body"}],
            "timeline": [{"type": "analyst_note", "summary": "secret timeline text", "timestamp": datetime.now(timezone.utc)}],
            "severity": "high",
        }
        alerts = [{"title": "private title", "description": "private description", "asset": "private-host", "username": "private-user", "rule_id": "BS-TEST", "mitre": []}]
        events = [{"event_type": "failed_login", "hostname": "private-host", "username": "private-user", "source_ip": "203.0.113.9", "raw_event": {"secret": "raw payload"}}]

        projected = minimize_incident_evidence(incident, alerts, events)
        serialized = str(projected)

        self.assertEqual(projected["incident"]["affected_asset_count"], 1)
        self.assertEqual(projected["incident"]["investigation_note_count"], 1)
        self.assertEqual(projected["alerts"][0]["rule_id"], "BS-TEST")
        for private_value in ("private-host", "private-user", "secret note body", "secret timeline text", "203.0.113.9", "raw payload", "private description"):
            self.assertNotIn(private_value, serialized)

    def test_response_parser_returns_only_model_text_blocks(self) -> None:
        result = _response_text({
            "output": [
                {"type": "reasoning", "content": [{"type": "reasoning_text", "text": "internal"}]},
                {"type": "message", "content": [{"type": "output_text", "text": "Observed facts: none supplied."}]},
            ]
        })
        self.assertEqual(result, "Observed facts: none supplied.")
        self.assertEqual(_response_text({"output": []}), "")

    def test_missing_api_key_keeps_assistant_disabled_without_network_call(self) -> None:
        with patch.dict(os.environ, {"BLACKSIGNAL_OPENAI_API_KEY": ""}):
            get_settings.cache_clear()
            with patch("backend.app.services.assistant._request_openai") as provider:
                with self.assertRaisesRegex(RuntimeError, "AssistantNotConfigured"):
                    asyncio.run(request_incident_advice("summary", {}))
                provider.assert_not_called()


if __name__ == "__main__":
    unittest.main()
