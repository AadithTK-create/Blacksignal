# API reference

The API is versioned under `/api/v1`. FastAPI publishes the OpenAPI document at `/openapi.json`; the interactive `/docs` page is available in development. All analyst APIs require a valid session cookie or bearer token unless noted.

| Area | Routes | Access |
|---|---|---|
| Health | `GET /api/v1/health/live` | Public; process liveness only, independent of MongoDB |
| Health | `GET /api/v1/health/ready` (also `/api/v1/health`) | Public; checks MongoDB and event-worker readiness |
| Authentication | `GET /api/v1/auth/methods`, `POST /api/v1/auth/login`, `GET /api/v1/auth/sso/start`, `GET /api/v1/auth/sso/callback`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me` | Sign-in method discovery and SSO routes public; other routes authenticated |
| Users | `GET/POST /api/v1/auth/users`, `PATCH /api/v1/auth/users/{id}/status` | Administrator; status changes revoke existing sessions and the UI prevents self-deactivation |
| Collector credentials | `GET/POST /api/v1/collector-credentials`, `POST /api/v1/collector-credentials/{id}/rotate`, `DELETE /api/v1/collector-credentials/{id}` | Organization administrator; created or rotated key is returned once |
| Dashboard | `GET /api/v1/dashboard` | Authenticated |
| Assets | `GET/POST /api/v1/assets`, `GET/PUT/DELETE /api/v1/assets/{id}` | Read authenticated; changes admin/analyst |
| Events | `POST /api/v1/events/ingest`, `POST /api/v1/events/ingest/batch` | Collector key; accepts durably queued work and returns HTTP 202 |
| Events | `GET /api/v1/events`, `GET /api/v1/events/{id}` | Analyst login; event responses include processing status |
| Events | `POST /api/v1/events/{id}/retry` | Administrator; requeues a dead-letter event |
| Alerts | `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}/status`, `PATCH /api/v1/alerts/{id}/assignment` | Read authenticated; changes admin/analyst |
| Incidents | `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`, status, assignment, and notes subroutes | Read authenticated; changes admin/analyst |
| Detections and audit | `GET /api/v1/detections`, `GET /api/v1/audit` | Authenticated users with read permission |
| Detection controls | `PATCH /api/v1/detections/{rule_id}` | Organization administrator; requires `enabled` and the current `expected_version` |
| Threat intelligence | `GET /api/v1/threat-intelligence/lookup`, `POST /api/v1/threat-intelligence/cache` | Local cache only; cache updates admin/analyst |
| Reports | `GET /api/v1/reports/incidents`, `GET /api/v1/reports/incidents/{id}.pdf` | Authenticated |
| Demo | `POST /api/v1/demo/import` | Administrator; generated records are simulated |
| AI assistant | `GET /api/v1/assistant/status`, `POST /api/v1/assistant/incidents/{id}` | Status authenticated; requests admin/analyst and optional provider key |

API responses include an `X-Request-ID` correlation header. Clients may send a 1–64 character alphanumeric, dot, underscore, or hyphen request ID; invalid values are replaced with a server-generated ID. Request IDs are included in application logs and should be treated as untrusted correlation data, not authentication.

The API also returns `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` headers. API responses are marked `Cache-Control: no-store` because they may contain security telemetry.

Login accepts `organization_slug` (defaults to `default`), username, and password. User sessions and application data are scoped to the selected organization. Collection endpoints use bounded page and page-size parameters. Event ingestion accepts `X-Collector-Key`; the key resolves to one active organization before a batch of 1–100 version-1 events is accepted, each with a maximum 128 KiB raw evidence object. Unsupported event schema versions are rejected with validation errors. Authentication uses an HttpOnly `blacksignal_access` cookie; the API also accepts bearer tokens for integrations. Passwords and stored collector-key hashes are never returned from user endpoints.

Organization administrators can rotate a collector key without changing its credential ID. Rotation replaces the current hash atomically and allows the previous hash for one hour so collectors can be updated; after that deadline only the new key is accepted. The new key is returned only by the rotation response and cannot be retrieved later. Revoke the credential to invalidate both current and overlap keys immediately.

Event ingestion returns accepted and duplicate counts; detection is asynchronous and queue state is visible through event details and the dashboard. Analysts can filter `GET /api/v1/events?processing_status=dead_letter` to find failed work. Per-organization admission capacity is configured with `BLACKSIGNAL_MAX_PENDING_EVENTS_PER_TENANT` (default 100,000). If the preflight observes a full queue, the API returns HTTP 503 with `Retry-After`. The count-and-insert preflight is not an atomic reservation, so simultaneous requests may briefly exceed the configured value. Five unsuccessful processing attempts move an event to `dead_letter`; an administrator can explicitly retry it from event details or with the retry endpoint.

Role names are `admin`, `analyst`, and `readonly`; admin applies within the current organization. Route authorization uses a centralized named-permission policy: analysts can investigate and update operational records but cannot manage users or collector credentials, while read-only users receive view permissions only. Permission names are checked when routes are registered so a typo fails startup rather than granting accidental access. Public self-registration is intentionally absent. `python scripts/create_admin.py` creates the first administrator in `default`; `python scripts/create_tenant.py` provisions another organization from the local administrative environment.

Organization administrators can deactivate or reactivate user accounts from Settings. Deactivation increments the account token version, so existing sessions stop working immediately; inactive users cannot sign in. Administrators cannot deactivate themselves or the last active administrator. A short per-organization MongoDB lease serializes status changes so simultaneous requests preserve that last-admin check.

Optional OIDC uses authorization code flow, discovery, state/nonce validation, and PKCE S256. An OIDC identity must provide a verified email and map to an active, administrator-provisioned user in the configured organization; SSO never auto-creates accounts or grants roles. `BLACKSIGNAL_AUTH_MODE=oidc` disables local password sign-in. MFA is controlled by the identity provider. This configuration currently supports one provider and one organization per BLACKSIGNAL deployment; group-to-role mapping and provider logout are not implemented.
