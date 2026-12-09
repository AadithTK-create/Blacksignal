"""Run an isolated Mongo-backed BLACKSIGNAL API smoke test and remove its test database."""

import asyncio
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import hashlib
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener
from uuid import uuid4

from pymongo import AsyncMongoClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.core.config import get_settings  # noqa: E402
from backend.app.core.security import hash_password  # noqa: E402


def _free_port() -> int:
    with closing(socket.socket()) as candidate:
        candidate.bind(("127.0.0.1", 0))
        return int(candidate.getsockname()[1])


class ApiSession:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.opener = build_opener(HTTPCookieProcessor(CookieJar()))

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        request_headers = dict(headers or {})
        data = None
        if body is not None:
            request_headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        request = Request(
            f"{self.base_url}{path}",
            data=data,
            headers=request_headers,
            method=method,
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, response.read(), dict(response.headers.items())
        except HTTPError as error:
            return error.code, error.read(), dict(error.headers.items())
        except URLError as error:
            raise AssertionError(f"Could not reach the local API at {path} ({type(error.reason).__name__}).") from None


def _json(response: tuple[int, bytes, dict[str, str]], expected: int = 200) -> dict[str, Any]:
    status, body, _ = response
    if status != expected:
        raise AssertionError(f"Expected HTTP {expected}, received HTTP {status}.")
    return json.loads(body) if body else {}


def _wait_for(session: ApiSession, path: str, predicate: Any, description: str) -> dict[str, Any]:
    """Poll an asynchronous API result for a bounded smoke-test interval."""
    deadline = time.monotonic() + 30
    latest: dict[str, Any] = {}
    while time.monotonic() < deadline:
        latest = _json(session.call("GET", path))
        if predicate(latest):
            return latest
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for {description}.")


async def _prepare_test_database(
    uri: str,
    name: str,
    password: str,
    tenant_b_password: str,
    tenant_b_collector_key: str,
) -> None:
    client = AsyncMongoClient(uri, serverSelectionTimeoutMS=3000)
    try:
        await client.admin.command({"ping": 1})
        database = client[name]
        await database.organizations.insert_one(
            {"_id": "default", "slug": "default", "name": "Smoke organization", "active": True}
        )
        await database.organizations.insert_one(
            {"_id": "tenant-b", "slug": "tenant-b", "name": "Second smoke organization", "active": True}
        )
        await database.users.create_index([("tenant_id", 1), ("username", 1)], unique=True)
        await database.users.insert_one(
            {
                "_id": str(uuid4()),
                "tenant_id": "default",
                "username": "smoke-admin",
                "password_hash": hash_password(password),
                "role": "admin",
                "active": True,
                "token_version": 0,
            }
        )
        await database.users.insert_one(
            {
                "_id": str(uuid4()),
                "tenant_id": "tenant-b",
                "username": "tenant-b-admin",
                "password_hash": hash_password(tenant_b_password),
                "role": "admin",
                "active": True,
                "token_version": 0,
            }
        )
        await database.assets.insert_one(
            {
                "_id": "tenant-b-asset",
                "tenant_id": "tenant-b",
                "hostname": "tenant-b-only-host",
                "ip_address": "192.0.2.201",
                "operating_system": "Test OS",
                "device_type": "server",
                "environment": "test",
                "criticality": "high",
                "owner": "tenant-b fixture",
                "monitoring_status": "active",
            }
        )
        tenant_b_now = datetime.now(timezone.utc)
        await database.events.insert_one(
            {
                "_id": "tenant-b-event",
                "source_event_id": "tenant-b-event",
                "tenant_id": "tenant-b",
                "timestamp": tenant_b_now,
                "ingested_at": tenant_b_now,
                "hostname": "tenant-b-only-host",
                "username": "tenant-b-user",
                "source": "json",
                "category": "authentication",
                "event_type": "failed_login",
                "severity": "medium",
                "raw_event": {"fixture": "tenant-b"},
                "processing_status": "complete",
            }
        )
        await database.alerts.insert_one(
            {
                "_id": "tenant-b-alert",
                "tenant_id": "tenant-b",
                "dedupe_key": "tenant-b-alert-dedupe",
                "title": "Tenant B fixture alert",
                "rule_id": "BS-TEST-001",
                "related_event_ids": ["tenant-b-event"],
                "timestamp": tenant_b_now,
                "status": "new",
                "severity": "medium",
            }
        )
        await database.incidents.insert_one(
            {
                "_id": "tenant-b-incident",
                "tenant_id": "tenant-b",
                "title": "Tenant B fixture incident",
                "related_alert_ids": ["tenant-b-alert"],
                "affected_assets": ["tenant-b-only-host"],
                "affected_users": ["tenant-b-user"],
                "created_at": tenant_b_now,
                "updated_at": tenant_b_now,
                "status": "open",
                "severity": "medium",
            }
        )
        await database.audit_logs.insert_one(
            {
                "_id": "tenant-b-audit",
                "tenant_id": "tenant-b",
                "actor": "tenant-b-admin",
                "action": "tenant_b_fixture_action",
                "target_type": "fixture",
                "timestamp": tenant_b_now,
            }
        )
        await database.collector_credentials.insert_one(
            {
                "_id": "tenant-b-collector",
                "tenant_id": "tenant-b",
                "key_hash": hashlib.sha256(tenant_b_collector_key.encode()).hexdigest(),
                "active": True,
            }
        )
    finally:
        await client.close()


async def _drop_test_database(uri: str, name: str) -> None:
    client = AsyncMongoClient(uri, serverSelectionTimeoutMS=3000)
    try:
        await client.drop_database(name)
    finally:
        await client.close()


async def _expire_collector_key_overlap(uri: str, name: str, credential_id: str) -> None:
    """Expire a rotated key in the isolated test DB so its deadline can be verified quickly."""

    client = AsyncMongoClient(uri, serverSelectionTimeoutMS=3000)
    try:
        await client[name].collector_credentials.update_one(
            {"_id": credential_id},
            {"$set": {"previous_valid_until": datetime.now(timezone.utc) - timedelta(seconds=1)}},
        )
    finally:
        await client.close()


async def _seed_login_baseline(uri: str, name: str) -> None:
    """Seed old successful logins directly into this isolated test database."""

    from datetime import datetime, timedelta, timezone

    client = AsyncMongoClient(uri, serverSelectionTimeoutMS=3000)
    try:
        now = datetime.now(timezone.utc)
        await client[name].events.insert_many(
            [
                {
                    "_id": f"smoke-baseline-{index}",
                    "source_event_id": f"smoke-baseline-{index}",
                    "tenant_id": "default",
                    "hostname": "smoke-auth-host",
                    "username": "baseline.user",
                    "timestamp": now - timedelta(days=index + 1),
                    "event_type": "successful_login",
                    "source_ip": f"198.51.100.{index + 1}",
                }
                for index in range(10)
            ]
        )
    finally:
        await client.close()


def main() -> int:
    settings = get_settings()
    if len(settings.jwt_secret.get_secret_value()) < 32:
        print("Set BLACKSIGNAL_JWT_SECRET in the ignored .env file before running this check.")
        return 2
    if len(settings.collector_api_key.get_secret_value()) < 32:
        print("Set BLACKSIGNAL_COLLECTOR_API_KEY in the ignored .env file before running this check.")
        return 2

    test_database = f"blacksignal_smoke_{uuid4().hex[:12]}"
    password = secrets.token_urlsafe(24)
    tenant_b_password = secrets.token_urlsafe(24)
    tenant_b_collector_key = secrets.token_urlsafe(48)
    port = _free_port()
    process: subprocess.Popen[str] | None = None
    server_logs = tempfile.TemporaryFile(mode="w+b")
    database_created = False
    try:
        asyncio.run(
            _prepare_test_database(
                settings.mongodb_uri.get_secret_value(),
                test_database,
                password,
                tenant_b_password,
                tenant_b_collector_key,
            )
        )
        database_created = True
        environment = os.environ.copy()
        environment["BLACKSIGNAL_MONGODB_DATABASE"] = test_database
        environment["BLACKSIGNAL_AUTH_MODE"] = "local"
        for oidc_setting in (
            "BLACKSIGNAL_OIDC_DISCOVERY_URL",
            "BLACKSIGNAL_OIDC_ISSUER",
            "BLACKSIGNAL_OIDC_CLIENT_ID",
            "BLACKSIGNAL_OIDC_CLIENT_SECRET",
            "BLACKSIGNAL_OIDC_CALLBACK_URL",
            "BLACKSIGNAL_OIDC_STATE_SECRET",
        ):
            environment[oidc_setting] = ""
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=ROOT,
            env=environment,
            stdout=server_logs,
            stderr=server_logs,
        )
        base_url = f"http://127.0.0.1:{port}"
        session = ApiSession(base_url)
        for _ in range(40):
            if process.poll() is not None:
                raise AssertionError("The API process exited during startup.")
            try:
                status, body, _ = session.call("GET", "/api/v1/health")
                if status == 200 and json.loads(body).get("status") == "ok":
                    break
            except (AssertionError, json.JSONDecodeError):
                pass
            time.sleep(0.25)
        else:
            raise AssertionError("The API did not connect to the isolated MongoDB test database.")

        unauthenticated = session.call("GET", "/api/v1/dashboard")
        if unauthenticated[0] != 401:
            raise AssertionError("Dashboard did not require authentication.")
        methods = _json(session.call("GET", "/api/v1/auth/methods"))
        if methods.get("local_enabled") is not True or methods.get("oidc_enabled") is not False:
            raise AssertionError("Local smoke-test authentication methods were not isolated from OIDC settings.")
        if session.call("GET", "/api/v1/auth/sso/start")[0] != 404:
            raise AssertionError("Unconfigured organization SSO should not be reachable.")

        login = _json(
            session.call(
                "POST",
                "/api/v1/auth/login",
                {"username": "smoke-admin", "password": password},
            )
        )
        if login.get("user", {}).get("role") != "admin":
            raise AssertionError("Admin login did not return the expected role.")
        second_admin_password = secrets.token_urlsafe(24)
        second_admin = _json(
            session.call(
                "POST",
                "/api/v1/auth/users",
                {"username": "smoke-admin-2", "password": second_admin_password, "role": "admin"},
            ),
            201,
        )
        second_admin_session = ApiSession(base_url)
        second_login = _json(
            second_admin_session.call(
                "POST", "/api/v1/auth/login", {"username": "smoke-admin-2", "password": second_admin_password}
            )
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            first_change = executor.submit(
                session.call,
                "PATCH",
                f"/api/v1/auth/users/{second_admin['id']}/status",
                {"active": False},
            )
            second_change = executor.submit(
                second_admin_session.call,
                "PATCH",
                f"/api/v1/auth/users/{login['user']['id']}/status",
                {"active": False},
            )
            first_change_status = first_change.result()[0]
            second_change_status = second_change.result()[0]
        if (first_change_status == 200) == (second_change_status == 200):
            raise AssertionError(
                "Concurrent administrator status changes did not preserve exactly one active administrator."
            )
        other_change_status = second_change_status if first_change_status == 200 else first_change_status
        if other_change_status not in {401, 409}:
            raise AssertionError(
                f"The competing administrator status change failed unexpectedly with HTTP {other_change_status}."
            )
        if first_change_status == 200:
            disabled_admin_session = second_admin_session
        else:
            disabled_admin_session = session
            session = second_admin_session
            login = second_login
        if disabled_admin_session.call("GET", "/api/v1/auth/me")[0] != 401:
            raise AssertionError("Concurrent account status change did not invalidate the disabled admin's session.")
        active_users = _json(session.call("GET", "/api/v1/auth/users"))
        if sum(1 for account in active_users["items"] if account["role"] == "admin" and account["active"]) != 1:
            raise AssertionError("Concurrent account changes did not leave exactly one active administrator.")
        assistant_status = _json(session.call("GET", "/api/v1/assistant/status"))
        if not isinstance(assistant_status.get("enabled"), bool) or "raw logs" not in assistant_status.get("privacy", ""):
            raise AssertionError("Optional assistant status did not report its disabled/configured privacy boundary.")
        if not assistant_status["enabled"]:
            if session.call("POST", "/api/v1/assistant/incidents/not-created", {"task": "summary"})[0] != 503:
                raise AssertionError("An unconfigured assistant did not return a safe unavailable response.")

        asset_body = {
            "hostname": "smoke-auth-host",
            "ip_address": "192.0.2.90",
            "operating_system": "Test OS",
            "device_type": "server",
            "environment": "test",
            "criticality": "critical",
            "owner": "smoke test",
        }
        asset = _json(session.call("POST", "/api/v1/assets", asset_body), 201)
        if asset.get("criticality") != "critical":
            raise AssertionError("Asset creation did not preserve criticality.")
        asset_id = asset["asset_id"]
        if _json(session.call("GET", f"/api/v1/assets/{asset_id}")).get("hostname") != asset_body["hostname"]:
            raise AssertionError("Asset detail lookup did not return the created asset.")
        default_assets = _json(session.call("GET", "/api/v1/assets"))
        if [row.get("hostname") for row in default_assets.get("items", [])] != ["smoke-auth-host"]:
            raise AssertionError("The default organization's asset list leaked or omitted tenant-scoped data.")

        if session.call("GET", "/api/v1/assets/tenant-b-asset")[0] != 404:
            raise AssertionError("An organization administrator read an asset from another organization.")
        if session.call("PUT", "/api/v1/assets/tenant-b-asset", asset_body)[0] != 404:
            raise AssertionError("An organization administrator changed another organization's asset.")
        for resource_path in (
            "/api/v1/events/tenant-b-event",
            "/api/v1/alerts/tenant-b-alert",
            "/api/v1/incidents/tenant-b-incident",
            "/api/v1/reports/incidents/tenant-b-incident.pdf",
        ):
            if session.call("GET", resource_path)[0] != 404:
                raise AssertionError(f"An organization administrator accessed another organization's record at {resource_path}.")
        if _json(session.call("GET", "/api/v1/audit?actor=tenant-b-admin")).get("total") != 0:
            raise AssertionError("Audit search returned another organization's audit record.")
        if session.call(
            "PATCH", "/api/v1/alerts/tenant-b-alert/assignment", {"assigned_analyst": "smoke-admin"}
        )[0] != 404:
            raise AssertionError("An organization administrator changed another organization's alert.")
        if _json(session.call("GET", "/api/v1/alerts")).get("total") != 0:
            raise AssertionError("The alert list exposed another organization's records.")
        if _json(session.call("GET", "/api/v1/incidents")).get("total") != 0:
            raise AssertionError("The incident list exposed another organization's records.")
        cross_tenant_ingestion = session.call(
            "POST",
            "/api/v1/events/ingest",
            {
                "event_id": "cross-tenant-collector-check",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "hostname": "tenant-b-only-host",
                "source": "json",
                "category": "authentication",
                "event_type": "failed_login",
            },
            {"X-Collector-Key": tenant_b_collector_key},
        )
        if cross_tenant_ingestion[0] != 401:
            raise AssertionError("A collector key from another organization was accepted in this session.")

        tenant_b_session = ApiSession(base_url)
        tenant_b_login = _json(
            tenant_b_session.call(
                "POST",
                "/api/v1/auth/login",
                {"organization_slug": "tenant-b", "username": "tenant-b-admin", "password": tenant_b_password},
            )
        )
        if tenant_b_login.get("user", {}).get("organization_slug") != "tenant-b":
            raise AssertionError("The second organization's session was not bound to its tenant.")
        tenant_b_rules = _json(tenant_b_session.call("GET", "/api/v1/detections"))
        tenant_b_lab_rule = next(rule for rule in tenant_b_rules["items"] if rule["rule_id"] == "BS-LAB-001")
        if tenant_b_lab_rule.get("enabled") is not True or tenant_b_lab_rule.get("config_version") != 0:
            raise AssertionError("Detection rule settings leaked across organization boundaries.")
        tenant_b_assets = _json(tenant_b_session.call("GET", "/api/v1/assets"))
        if [row.get("hostname") for row in tenant_b_assets.get("items", [])] != ["tenant-b-only-host"]:
            raise AssertionError("The second organization saw another organization's asset data.")
        for resource, expected_total in (("events", 1), ("alerts", 1), ("incidents", 1)):
            scoped_result = _json(tenant_b_session.call("GET", f"/api/v1/{resource}"))
            if scoped_result.get("total") != expected_total:
                raise AssertionError(f"The second organization's {resource} list did not remain tenant-scoped.")
        if tenant_b_session.call("GET", f"/api/v1/assets/{asset_id}")[0] != 404:
            raise AssertionError("The second organization read the first organization's asset.")

        if session.call("POST", "/api/v1/collector-credentials/tenant-b-collector/rotate")[0] != 404:
            raise AssertionError("An organization administrator rotated another organization's collector key.")
        created_credential = _json(
            tenant_b_session.call(
                "POST", "/api/v1/collector-credentials", {"label": "rotation smoke test"}
            ),
            201,
        )
        credential_id = created_credential["credential_id"]
        old_key = created_credential["credential"]
        rotated_credential = _json(
            tenant_b_session.call(
                "POST", f"/api/v1/collector-credentials/{credential_id}/rotate"
            )
        )
        new_key = rotated_credential["credential"]
        if new_key == old_key or not rotated_credential.get("previous_key_valid_until"):
            raise AssertionError("Collector key rotation did not issue a replacement with an overlap deadline.")
        credential_rows = _json(tenant_b_session.call("GET", "/api/v1/collector-credentials"))
        rotated_row = next(row for row in credential_rows["items"] if row["credential_id"] == credential_id)
        if "key_hash" in rotated_row or "previous_key_hash" in rotated_row:
            raise AssertionError("Collector credential listing exposed a stored key hash.")

        collector_session = ApiSession(base_url)
        rotation_event = {
            "event_id": "collector-rotation-overlap",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "hostname": "tenant-b-only-host",
            "source": "json",
            "category": "authentication",
            "event_type": "failed_login",
        }
        old_key_header = {"X-Collector-Key": old_key}
        new_key_header = {"X-Collector-Key": new_key}
        if _json(collector_session.call("POST", "/api/v1/events/ingest", rotation_event, old_key_header), 202).get("accepted") != 1:
            raise AssertionError("The previous collector key did not work during the rotation overlap.")
        asyncio.run(
            _expire_collector_key_overlap(
                settings.mongodb_uri.get_secret_value(), test_database, credential_id
            )
        )
        expired_key_event = {**rotation_event, "event_id": "collector-rotation-expired"}
        if collector_session.call("POST", "/api/v1/events/ingest", expired_key_event, old_key_header)[0] != 401:
            raise AssertionError("The previous collector key remained valid after its overlap deadline.")
        if _json(collector_session.call("POST", "/api/v1/events/ingest", expired_key_event, new_key_header), 202).get("accepted") != 1:
            raise AssertionError("The rotated collector key was not valid after the overlap deadline.")
        _json(
            tenant_b_session.call(
                "DELETE", f"/api/v1/collector-credentials/{credential_id}"
            ),
            204,
        )
        if collector_session.call(
            "POST", "/api/v1/events/ingest", {**expired_key_event, "event_id": "collector-rotation-revoked"}, new_key_header
        )[0] != 401:
            raise AssertionError("Revoking a rotated credential did not invalidate its current key.")

        revoke_created = _json(
            tenant_b_session.call(
                "POST", "/api/v1/collector-credentials", {"label": "revocation smoke test"}
            ),
            201,
        )
        revoke_rotated = _json(
            tenant_b_session.call(
                "POST",
                f"/api/v1/collector-credentials/{revoke_created['credential_id']}/rotate",
            )
        )
        _json(
            tenant_b_session.call(
                "DELETE", f"/api/v1/collector-credentials/{revoke_created['credential_id']}"
            ),
            204,
        )
        for revoked_key in (revoke_created["credential"], revoke_rotated["credential"]):
            if collector_session.call(
                "POST",
                "/api/v1/events/ingest",
                {**expired_key_event, "event_id": f"revoked-{hashlib.sha256(revoked_key.encode()).hexdigest()[:12]}"},
                {"X-Collector-Key": revoked_key},
            )[0] != 401:
                raise AssertionError("Revoking a credential did not invalidate both rotation keys.")

        _json(tenant_b_session.call("POST", "/api/v1/auth/logout"), 204)

        now = time.time()
        events = []
        for index in range(6):
            successful = index == 5
            events.append(
                {
                    "event_id": f"smoke-auth-{index}",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - (6 - index))),
                    "hostname": "smoke-auth-host",
                    "host_id": "smoke-auth-host",
                    "username": "smoke.user",
                    "source": "json",
                    "category": "authentication",
                    "event_type": "successful_login" if successful else "failed_login",
                    "source_ip": "203.0.113.77",
                    "severity": "low" if successful else "medium",
                    "raw_event": {"test": True, "sequence": index},
                    "tags": ["integration-test"],
                }
            )
        collector_header = {"X-Collector-Key": settings.collector_api_key.get_secret_value()}
        ingestion = _json(
            session.call("POST", "/api/v1/events/ingest/batch", {"events": events}, collector_header),
            202,
        )
        if ingestion.get("accepted") != 6 or ingestion.get("queued") != 6:
            raise AssertionError("Event ingestion did not durably queue the expected six events.")
        duplicate = _json(
            session.call("POST", "/api/v1/events/ingest/batch", {"events": events}, collector_header),
            202,
        )
        if duplicate.get("accepted") != 0 or duplicate.get("duplicates") != 6:
            raise AssertionError("Duplicate event IDs were not deduplicated.")
        _wait_for(
            session,
            "/api/v1/alerts",
            lambda result: result.get("total") == 2,
            "background authentication detections",
        )
        explorer = _json(session.call("GET", "/api/v1/events?hostname=smoke-auth-host&source=json&search=smoke.user"))
        if explorer.get("total") != 6 or "raw_event" in explorer.get("items", [{}])[0]:
            raise AssertionError("Event explorer filters or bounded summary projection failed.")
        event_detail = _json(session.call("GET", "/api/v1/events/smoke-auth-0"))
        if not event_detail.get("raw_event"):
            raise AssertionError("Event detail did not preserve original source evidence.")

        indicator = "192.0.2.55"
        cached = _json(
            session.call(
                "POST",
                "/api/v1/threat-intelligence/cache",
                {
                    "indicator_type": "ip",
                    "value": indicator,
                    "assessment": "suspicious",
                    "source": "smoke test",
                    "confidence": 80,
                    "notes": "Synthetic local test indicator.",
                },
            ),
            201,
        )
        if cached.get("assessment") != "suspicious":
            raise AssertionError("The smoke-test indicator was not cached locally.")

        asyncio.run(_seed_login_baseline(settings.mongodb_uri.get_secret_value(), test_database))
        rule_events = []
        event_specs = [
            ("smoke-group-change", "windows_event", "security_group_membership_change", "account_management", "smoke.user", "203.0.113.78", {"event_id": 4728}, []),
            ("smoke-audit-policy", "windows_event", "audit_policy_changed", "audit_configuration", "smoke.admin", None, {"event_id": 4719}, []),
            ("smoke-log-clear", "windows_event", "security_log_cleared", "audit_configuration", "smoke.admin", None, {"event_id": 1102}, []),
            ("smoke-sysmon-lab", "sysmon", "process_create", "process", "smoke.user", None, {"image": "powershell.exe"}, ["lab_suspicious_process"]),
            ("smoke-local-indicator", "json", "security_notice", "network", "intel.user", indicator, {"test": True}, []),
            ("smoke-new-login-source", "windows_event", "successful_login", "authentication", "baseline.user", "203.0.113.99", {"event_id": 4624}, []),
        ]
        for index, (event_id, source, event_type, category, username, source_ip, raw_event, tags) in enumerate(event_specs):
            rule_events.append({
                "event_id": event_id,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + index + 2)),
                "hostname": "smoke-auth-host",
                "host_id": "smoke-auth-host",
                "username": username,
                "source": source,
                "category": category,
                "event_type": event_type,
                "source_ip": source_ip,
                "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" if source == "sysmon" else None,
                "severity": "low",
                "raw_event": raw_event,
                "tags": tags,
            })
        rule_catalog = _json(session.call("GET", "/api/v1/detections"))
        lab_rule = next(rule for rule in rule_catalog["items"] if rule["rule_id"] == "BS-LAB-001")
        if not lab_rule["enabled"] or lab_rule["config_version"] != 0:
            raise AssertionError("A new organization's shipped detection defaults were not enabled at version zero.")
        disabled_rule = _json(
            session.call(
                "PATCH",
                "/api/v1/detections/BS-LAB-001",
                {"enabled": False, "expected_version": 0},
            )
        )
        if disabled_rule.get("config_version") != 1 or disabled_rule.get("enabled") is not False:
            raise AssertionError("Detection rule disablement was not versioned and persisted.")
        stale_update = session.call(
            "PATCH",
            "/api/v1/detections/BS-LAB-001",
            {"enabled": True, "expected_version": 0},
        )
        if stale_update[0] != 409:
            raise AssertionError("A stale detection rule update was not rejected.")
        rule_result = _json(
            session.call("POST", "/api/v1/events/ingest/batch", {"events": rule_events}, collector_header),
            202,
        )
        if rule_result.get("accepted") != len(rule_events) or rule_result.get("queued") != len(rule_events):
            raise AssertionError("The detection-rule events were not durably queued.")

        _wait_for(
            session,
            "/api/v1/alerts",
            lambda result: result.get("total") == 7,
            "enabled Windows, local-indicator, and login-baseline detections",
        )
        completed_rule_events = _wait_for(
            session,
            "/api/v1/events?hostname=smoke-auth-host&processing_status=complete&page_size=100",
            lambda result: result.get("total") == 12
            and all(item.get("processing_status") == "complete" for item in result.get("items", [])),
            "all rule-control events to finish processing",
        )
        if any(item.get("event_type") == "process_create" and item.get("processing_status") == "dead_letter" for item in completed_rule_events.get("items", [])):
            raise AssertionError("A disabled detection rule caused an event-processing failure.")

        reenabled_rule = _json(
            session.call(
                "PATCH",
                "/api/v1/detections/BS-LAB-001",
                {"enabled": True, "expected_version": 1},
            )
        )
        if reenabled_rule.get("config_version") != 2 or reenabled_rule.get("enabled") is not True:
            raise AssertionError("Detection rule re-enablement did not advance its version.")
        enabled_lab_event = {
            "event_id": "smoke-sysmon-lab-after-enable",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 10)),
            "hostname": "smoke-auth-host",
            "host_id": "smoke-auth-host",
            "username": "smoke.user",
            "source": "sysmon",
            "category": "process",
            "event_type": "process_create",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "severity": "low",
            "raw_event": {"image": "powershell.exe"},
            "tags": ["lab_suspicious_process"],
        }
        enabled_ingestion = _json(
            session.call(
                "POST", "/api/v1/events/ingest", enabled_lab_event, collector_header
            ),
            202,
        )
        if enabled_ingestion.get("accepted") != 1:
            raise AssertionError("The event was not accepted after its rule was re-enabled.")
        _wait_for(
            session,
            "/api/v1/alerts",
            lambda result: result.get("total") == 8,
            "the re-enabled lab detection",
        )

        alerts = _json(session.call("GET", "/api/v1/alerts"))
        incidents = _json(session.call("GET", "/api/v1/incidents"))
        if alerts.get("total") != 8 or incidents.get("total") != 1:
            raise AssertionError("Detection and correlation did not create the expected alert/incident counts.")
        incident_id = incidents["items"][0]["incident_id"]
        if _json(session.call("PATCH", f"/api/v1/alerts/{alerts['items'][0]['alert_id']}/assignment", {"assigned_analyst": "smoke-admin"})).get("assigned_analyst") != "smoke-admin":
            raise AssertionError("Alert assignment was not saved.")
        if _json(session.call("PATCH", f"/api/v1/incidents/{incident_id}/assignment", {"assigned_analyst": "smoke-admin"})).get("assigned_analyst") != "smoke-admin":
            raise AssertionError("Incident assignment was not saved.")
        note = _json(
            session.call(
                "POST",
                f"/api/v1/incidents/{incident_id}/notes",
                {"content": "Integration test: analyst note saved."},
            ),
            201,
        )
        if note.get("author") != login["user"]["username"]:
            raise AssertionError("Incident note did not record its author.")

        pdf_status, pdf_body, pdf_headers = session.call(
            "GET", f"/api/v1/reports/incidents/{incident_id}.pdf"
        )
        pdf_type = next((value for key, value in pdf_headers.items() if key.lower() == "content-type"), "")
        if pdf_status != 200 or not pdf_body.startswith(b"%PDF") or "application/pdf" not in pdf_type:
            raise AssertionError(f"Incident report response was HTTP {pdf_status} with type {pdf_type or 'unknown'}.")

        lookup = _json(
            session.call(
                "GET",
                f"/api/v1/threat-intelligence/lookup?indicator_type=ip&value={indicator}",
            )
        )
        if cached.get("assessment") != "suspicious" or not lookup.get("found") or lookup.get("external_lookup_performed"):
            raise AssertionError("Local threat intelligence did not remain local or return its cached assessment.")

        imported = _json(session.call("POST", "/api/v1/demo/import"))
        if not imported.get("simulated") or imported.get("events_inserted") != 6:
            raise AssertionError("Explicit demo import did not label and insert simulated records.")
        repeated_import = session.call("POST", "/api/v1/demo/import")
        if repeated_import[0] != 409:
            raise AssertionError("Demo import was not protected against duplicate seeding.")
        dashboard = _json(session.call("GET", "/api/v1/dashboard"))
        if dashboard.get("simulated_events") != 6 or dashboard.get("totals", {}).get("events") != 29:
            raise AssertionError("Dashboard did not report real test database counts and simulated labels.")
        rule_audit = _json(session.call("GET", "/api/v1/audit?action=detection_rule_updated"))
        if rule_audit.get("total") != 2:
            raise AssertionError("Detection rule changes were not audit logged.")
        rule_history = _json(session.call("GET", "/api/v1/detections"))
        changed_lab_rule = next(rule for rule in rule_history["items"] if rule["rule_id"] == "BS-LAB-001")
        if len(changed_lab_rule.get("change_history", [])) != 2:
            raise AssertionError("Versioned detection history was not kept with its rule configuration.")

        updated_asset = {**asset_body, "owner": "updated smoke test"}
        if _json(session.call("PUT", f"/api/v1/assets/{asset_id}", updated_asset)).get("owner") != "updated smoke test":
            raise AssertionError("Asset update did not persist the new owner.")
        _json(session.call("PATCH", f"/api/v1/incidents/{incident_id}/status", {"status": "resolved", "resolution": "Smoke workflow resolved.", "closure_reason": "Automated integration check."}))
        if session.call("DELETE", f"/api/v1/assets/{asset_id}")[0] != 204:
            raise AssertionError("Administrator asset delete failed.")

        # Use a known only-in-memory password for the test-only read-only account.
        readonly_password = secrets.token_urlsafe(24)
        readonly_user = _json(
            session.call(
                "POST",
                "/api/v1/auth/users",
                {"username": "smoke-reader", "password": readonly_password, "role": "readonly"},
            ),
            201,
        )
        active_reader_session = ApiSession(base_url)
        _json(active_reader_session.call("POST", "/api/v1/auth/login", {"username": "smoke-reader", "password": readonly_password}))
        if session.call(
            "PATCH", f"/api/v1/auth/users/{login['user']['id']}/status", {"active": False}
        )[0] != 409:
            raise AssertionError("An administrator was allowed to deactivate their own account.")
        deactivated = _json(
            session.call(
                "PATCH", f"/api/v1/auth/users/{readonly_user['id']}/status", {"active": False}
            )
        )
        if deactivated.get("active") is not False:
            raise AssertionError("The administrator could not deactivate an analyst account.")
        if active_reader_session.call("GET", "/api/v1/auth/me")[0] != 401:
            raise AssertionError("Deactivation did not invalidate the analyst's active session.")
        if active_reader_session.call(
            "POST", "/api/v1/auth/login", {"username": "smoke-reader", "password": readonly_password}
        )[0] != 401:
            raise AssertionError("A deactivated analyst was allowed to sign in.")
        _json(
            session.call(
                "PATCH", f"/api/v1/auth/users/{readonly_user['id']}/status", {"active": True}
            )
        )
        _json(session.call("POST", "/api/v1/auth/logout"), 204)
        reader_session = ApiSession(base_url)
        _json(reader_session.call("POST", "/api/v1/auth/login", {"username": "smoke-reader", "password": readonly_password}))
        forbidden = reader_session.call("POST", "/api/v1/assets", asset_body)
        if forbidden[0] != 403:
            raise AssertionError("Read-only analyst was able to modify assets.")
        assistant_forbidden = reader_session.call("POST", f"/api/v1/assistant/incidents/{incident_id}", {"task": "summary"})
        if assistant_forbidden[0] != 403:
            raise AssertionError("Read-only analyst was able to request AI assistance.")
        detection_forbidden = reader_session.call(
            "PATCH", "/api/v1/detections/BS-LAB-001", {"enabled": False, "expected_version": 2}
        )
        if detection_forbidden[0] != 403:
            raise AssertionError("Read-only analyst was able to change detection configuration.")
        status_forbidden = reader_session.call(
            "PATCH", f"/api/v1/auth/users/{readonly_user['id']}/status", {"active": False}
        )
        if status_forbidden[0] != 403:
            raise AssertionError("A read-only analyst was able to change account status.")
        _json(reader_session.call("GET", "/api/v1/dashboard"))
        _json(reader_session.call("POST", "/api/v1/auth/logout"), 204)
        if reader_session.call("GET", "/api/v1/auth/me")[0] != 401:
            raise AssertionError("Logout did not revoke the current session.")

        print("API smoke verification passed: health, auth/RBAC, account deactivation/session invalidation/reactivation, cross-tenant isolation, collector credential rotation/overlap/expiry/revocation, versioned detection controls, asset CRUD, event search/evidence, ingestion/dedupe, detection/correlation workflows, PDF, local TI, demo labels, and dashboard metrics.")
        return 0
    except Exception as error:
        print(f"API smoke verification failed ({type(error).__name__}): {error}")
        server_logs.seek(0)
        log_lines = server_logs.read().decode("utf-8", errors="replace").splitlines()
        initialization_lines = [
            line for line in log_lines
            if "MongoDB initialization failed" in line or "MongoDB index initialization failed" in line
        ]
        if initialization_lines:
            print("API startup diagnostic:")
            for line in initialization_lines[-5:]:
                print(line)
        traceback_index = max((index for index, line in enumerate(log_lines) if "Traceback (most recent call last)" in line), default=-1)
        if traceback_index >= 0:
            print("API error trace (temporary test data only):")
            for line in log_lines[traceback_index:][-18:]:
                print(line)
        return 1
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if database_created:
            try:
                asyncio.run(_drop_test_database(settings.mongodb_uri.get_secret_value(), test_database))
            except Exception as cleanup_error:
                print(f"Could not remove isolated smoke-test database ({type(cleanup_error).__name__}).")
        server_logs.close()


if __name__ == "__main__":
    raise SystemExit(main())
