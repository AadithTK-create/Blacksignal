"""Regression checks for the centralized role-to-permission policy."""

import unittest

from backend.app.core.dependencies import has_permission, require_permission


class PermissionPolicyTests(unittest.TestCase):
    def test_readonly_role_cannot_mutate_cases_or_assets(self) -> None:
        readonly = {"role": "readonly"}
        self.assertTrue(has_permission(readonly, "alerts:read"))
        self.assertTrue(has_permission(readonly, "incidents:read"))
        self.assertFalse(has_permission(readonly, "alerts:manage"))
        self.assertFalse(has_permission(readonly, "assets:write"))
        self.assertFalse(has_permission(readonly, "events:retry"))

    def test_analyst_can_investigate_but_cannot_administer_identity(self) -> None:
        analyst = {"role": "analyst"}
        self.assertTrue(has_permission(analyst, "incidents:manage"))
        self.assertTrue(has_permission(analyst, "threat_intelligence:write"))
        self.assertFalse(has_permission(analyst, "users:manage"))
        self.assertFalse(has_permission(analyst, "collector_credentials:manage"))

    def test_admin_has_administrative_permissions_and_unknown_policy_fails_closed(self) -> None:
        admin = {"role": "admin"}
        self.assertTrue(has_permission(admin, "users:manage"))
        self.assertTrue(has_permission(admin, "events:retry"))
        self.assertTrue(has_permission(admin, "detections:manage"))
        self.assertFalse(has_permission({"role": "analyst"}, "detections:manage"))
        self.assertFalse(has_permission({"role": "unknown"}, "dashboard:read"))
        with self.assertRaisesRegex(ValueError, "Unknown application permission"):
            require_permission("unregistered:permission")


if __name__ == "__main__":
    unittest.main()
