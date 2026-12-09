"""Unit checks for BLACKSIGNAL security, validation, and scoring primitives."""

import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from pydantic import ValidationError

from backend.app.core.config import Settings, get_settings
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from backend.app.schemas.domain import EventBatch, EventIn, UserCreate
from backend.app.services.risk import score_risk
from backend.app.api.threat_intelligence import normalize_indicator
from fastapi import HTTPException


class SecurityPrimitiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env_patch = patch.dict(
            os.environ,
            {"BLACKSIGNAL_JWT_SECRET": "test-secret-value-with-more-than-32-characters"},
        )
        self.env_patch.start()
        get_settings.cache_clear()

    def tearDown(self) -> None:
        self.env_patch.stop()
        get_settings.cache_clear()

    def test_password_hash_round_trip_and_unique_salts(self) -> None:
        first = hash_password("a-long-test-password")
        second = hash_password("a-long-test-password")
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password("a-long-test-password", first))
        self.assertFalse(verify_password("incorrect-password", first))
        self.assertFalse(verify_password("anything", "malformed"))

    def test_access_token_round_trip_and_signature_validation(self) -> None:
        token = create_access_token("analyst-id", "analyst")
        self.assertEqual(decode_access_token(token)["sub"], "analyst-id")
        header, payload, signature = token.split(".")
        tampered = f"{header}.{payload}.{signature[:-1]}x"
        with self.assertRaises(HTTPException) as raised:
            decode_access_token(tampered)
        self.assertEqual(raised.exception.status_code, 401)

    def test_event_timestamp_normalizes_to_utc(self) -> None:
        event = EventIn(
            timestamp=datetime(2026, 1, 2, 3, 4, 5),
            hostname="LAB-HOST",
            source="json",
            category="User Login",
            event_type="Failed Login",
        )
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)
        self.assertEqual(event.hostname, "lab-host")
        self.assertEqual(event.category, "user_login")
        self.assertEqual(event.event_type, "failed_login")
        self.assertEqual(event.schema_version, 1)

    def test_unknown_event_schema_versions_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            EventIn(
                schema_version=2,
                timestamp=datetime.now(timezone.utc),
                hostname="lab-host",
                source="json",
                category="authentication",
                event_type="failed_login",
            )

    def test_event_batch_and_raw_evidence_are_bounded(self) -> None:
        with self.assertRaises(ValidationError):
            EventIn(
                timestamp=datetime.now(timezone.utc),
                hostname="host",
                source="json",
                category="process",
                event_type="start",
                raw_event={"payload": "x" * (128 * 1024)},
            )
        base = {
            "timestamp": datetime.now(timezone.utc),
            "hostname": "host",
            "source": "json",
            "category": "process",
            "event_type": "start",
        }
        with self.assertRaises(ValidationError):
            EventBatch(events=[base] * 101)

    def test_risk_score_is_bounded_and_explained(self) -> None:
        result = score_risk("critical", 100, "critical", related_events=20, correlated_alerts=10)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "critical")
        self.assertIn("formula", result["score_explanation"])

    def test_local_indicator_validation(self) -> None:
        self.assertEqual(normalize_indicator("ip", "192.0.2.1"), "192.0.2.1")
        self.assertEqual(normalize_indicator("domain", "EXAMPLE.ORG."), "example.org")
        self.assertEqual(normalize_indicator("hash", "A" * 64), "a" * 64)
        with self.assertRaises(HTTPException):
            normalize_indicator("ip", "not-an-ip")

    def test_oidc_only_authentication_requires_complete_provider_settings(self) -> None:
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, auth_mode="oidc")

        settings = Settings(
            _env_file=None,
            auth_mode="oidc",
            oidc_discovery_url="http://127.0.0.1:8080/.well-known/openid-configuration",
            oidc_client_id="blacksignal-test",
            oidc_client_secret="provider-client-secret",
            oidc_callback_url="http://127.0.0.1:8000/api/v1/auth/sso/callback",
            oidc_state_secret="local-oidc-state-secret-with-more-than-32-characters",
        )
        self.assertTrue(settings.oidc_enabled)
        self.assertEqual(settings.auth_mode, "oidc")

    def test_oidc_partial_configuration_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            Settings(
                _env_file=None,
                oidc_discovery_url="https://identity.example/.well-known/openid-configuration",
                oidc_client_id="client-id",
            )

    def test_user_email_is_normalized_for_identity_linking(self) -> None:
        user = UserCreate(
            username="analyst.one",
            password="temporary-password-123",
            email=" Analyst.One@Example.org ",
        )
        self.assertEqual(user.email, "analyst.one@example.org")
        with self.assertRaises(ValidationError):
            UserCreate(
                username="analyst.two",
                password="temporary-password-123",
                email="not-an-email",
            )


if __name__ == "__main__":
    unittest.main()
