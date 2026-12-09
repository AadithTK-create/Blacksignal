"""Offline tests for source parsing and secure collector configuration."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from collectors.common.client import CollectorClient, CollectorTransportError
from collectors.linux.auth_log_collector import _event_from_line, poll_once


class LinuxAuthParserTests(unittest.TestCase):
    def test_failed_and_successful_ssh_lines_are_normalized(self) -> None:
        failure = _event_from_line(
            b"Nov 30 12:13:14 lab sshd[123]: Failed password for invalid user guest from 203.0.113.8 port 4444 ssh2\n",
            "LAB",
            21,
            100,
        )
        success = _event_from_line(
            b"Nov 30 12:13:15 lab sshd[124]: Accepted publickey for analyst from 2001:db8::1 port 4444 ssh2\n",
            "lab",
            21,
            120,
        )

        self.assertEqual(failure["event_type"], "failed_login")
        self.assertEqual(failure["username"], "guest")
        self.assertEqual(failure["hostname"], "LAB")
        self.assertEqual(success["event_type"], "successful_login")
        self.assertEqual(success["source_ip"], "2001:db8::1")
        self.assertNotEqual(failure["event_id"], success["event_id"])

    def test_non_authentication_and_unstructured_lines_are_ignored(self) -> None:
        self.assertIsNone(_event_from_line(b"Nov 30 12:13:14 lab sshd[1]: Server listening\n", "lab", 1, 0))
        self.assertIsNone(_event_from_line(b"not a syslog record\n", "lab", 1, 0))

    def test_incomplete_trailing_line_is_not_checkpointed(self) -> None:
        class FakeClient:
            def __init__(self) -> None:
                self.events = []

            def send_events(self, events):
                self.events.extend(events)
                return {"accepted": len(events), "duplicates": 0}

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "auth.log"
            state = Path(temporary) / "state.json"
            path.write_bytes(
                b"Nov 30 12:13:14 lab sshd[123]: Failed password for root from 203.0.113.8 port 4444 ssh2\n"
                b"Nov 30 12:13:15 lab sshd[124]: Failed password for root from 203.0.113.8 port 4444 ssh2"
            )
            client = FakeClient()
            poll_once(path, state, client, from_beginning=True)
            import json

            saved = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(len(client.events), 1)
            self.assertEqual(saved["offset"], path.read_bytes().find(b"Nov 30 12:13:15"))


class CollectorTransportTests(unittest.TestCase):
    def test_remote_http_and_missing_keys_are_rejected(self) -> None:
        with patch.dict(os.environ, {"BLACKSIGNAL_API_BASE_URL": "http://collector.example", "BLACKSIGNAL_COLLECTOR_API_KEY": "x" * 40}):
            with self.assertRaises(CollectorTransportError):
                CollectorClient()
        with patch.dict(os.environ, {"BLACKSIGNAL_API_BASE_URL": "http://127.0.0.1:8000", "BLACKSIGNAL_COLLECTOR_API_KEY": "short"}):
            with self.assertRaises(CollectorTransportError):
                CollectorClient()


if __name__ == "__main__":
    unittest.main()
