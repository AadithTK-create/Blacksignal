# BLACKSIGNAL architecture

## Request and event flow

```text
Windows Security / Sysmon / Linux SSH / JSON batch
               │ collector key, schema checks, rate limit
               ▼
       FastAPI ingestion API ──> MongoDB event + queue state
                                          │ atomic lease claim
                                          ▼
                                standalone event-worker service
                                          │ retries / dead letter
                                          ▼
                                   alerts and correlation
                                          │
                                    incident workflow
                                            │
                  Next.js dashboard <───────┤
                  PDF incident reports <────┘
```

## Backend boundaries

- `backend/app/api/` implements versioned HTTP endpoints and request authorization.
- `backend/app/schemas/` validates and normalizes external data at the API boundary.
- `backend/app/detections/` evaluates normalized events and emits deduplicated findings.
- `backend/app/services/` contains risk scoring, audit writing, reporting, and optional assistant calls.
- `backend/app/core/` owns configuration, MongoDB lifecycle, authentication, logging, and rate limits.
- MongoDB stores events, users, assets, alerts, incidents, collector heartbeat data, threat indicators, and audit records.
- Each organization has a stable tenant ID. Request handlers receive a `TenantScopedDatabase`; every application collection query, write, update, delete, and aggregation is constrained to that tenant. Control-plane access to organization and collector-key lookup is limited to authentication/provisioning code.
- Analyst sessions carry a tenant claim and are checked against an active user in that same tenant. Collector keys are resolved to one active organization before ingestion. Organization keys can rotate with an atomic hash replacement and a one-hour previous-key overlap; revocation disables both hashes immediately. The legacy `.env` collector key resolves only to the `default` organization.
- Optional OIDC uses Authlib discovery-backed authorization code flow with state, nonce, PKCE S256, and a short-lived HttpOnly state cookie signed with a separate secret. Verified provider email links only to an active, administrator-provisioned account in the configured organization; roles remain assigned locally. OIDC-only mode disables local password login. MFA is an identity-provider policy, not a BLACKSIGNAL second factor.
- MongoDB is a required startup dependency; the process fails startup rather than serving partial application traffic when indexes or connectivity are unavailable.
- `/api/v1/health/live` is dependency-independent liveness; `/api/v1/health/ready` checks MongoDB and a recent event-worker heartbeat before traffic is routed.
- Each API response carries a validated or server-generated `X-Request-ID`; application logs include the same correlation value without logging credentials or event bodies by default.
- Login, collector, and AI request limits use atomic fixed-window MongoDB counters with TTL cleanup, so limits are shared by API processes instead of silently resetting per worker. Login limits apply by source address and normalized username. The limiter fails closed with a service-unavailable response if its backing store is unavailable.

## Frontend

The Next.js App Router application provides login and authenticated dashboard routes. Client components fetch the FastAPI API with browser credentials so the HttpOnly session cookie is sent. Metrics come from MongoDB aggregation results; empty datasets render zeros and empty states. Demo import is an explicit administrator action, and simulated records retain their label.

## Event contract

Collectors submit batches of at most 100 version-1 validated events. Unknown schema versions are rejected, so collector/backend upgrades require an explicit compatible version change. Timestamps are converted to UTC, event labels and hostnames are normalized, raw evidence is capped at 128 KiB per event, and `(tenant_id, source_event_id)` uniqueness suppresses retries. Collector updates are rate-limited and authenticated by an organization-bound `X-Collector-Key`. Ingestion durably inserts an event with `processing_status=pending` before returning HTTP 202; detection runs asynchronously. Compose runs a standalone worker service; direct API runs start an in-process worker by default, configurable with `BLACKSIGNAL_EVENT_WORKER_ENABLED`. MongoDB atomic leases coordinate multiple worker replicas; workers renew leases during long jobs and expired leases recover after a crash. Transient errors retry with bounded exponential delays; expired leases that have exhausted the five-attempt ceiling move to `dead_letter` without another claim. Ingestion deduplicates event IDs within a batch and against stored events before a per-tenant queue-capacity preflight. When that preflight observes the configured maximum (`BLACKSIGNAL_MAX_PENDING_EVENTS_PER_TENANT`), it returns HTTP 503 with `Retry-After`. This check is not an atomic reservation: concurrent API requests can each pass using the same available capacity and briefly exceed the limit. Deployments requiring a strict hard cap need an atomic per-tenant reservation mechanism or a broker quota. Dashboard queue counts expose pending, processing, and dead-letter records. An administrator can requeue a dead-letter event. This MongoDB-backed queue and worker split are suitable for modest deployments; a dedicated broker remains a later scale-out step.

## Detection and correlation

The initial rules target repeated failed authentication and a successful authentication following repeated failures. They only assert suspicious behavior and retain evidence event references. Alerts are deduplicated by rule, host/user context, and time bucket. A new alert joins an open incident from the last 24 hours when the asset or user matches; the stored correlation explanation records that decision.

## Optional AI data path

AI is off unless an API key is configured. An analyst request sends at most 20 alert summaries, 200 normalized event summaries, and 100 timeline type/timestamp pairs, with no raw event payload, analyst note body, username, hostname, or IP address. The backend calls the OpenAI Responses API with storage disabled, bounded output, and evidence-only instructions. The response is returned as advisory text, is not persisted as evidence, and cannot update or close the incident. If the provider is unavailable, the rest of BLACKSIGNAL continues to work.

## Deployment boundary

Compose runs the API, standalone event worker, and frontend as non-root services and MongoDB with root authentication plus a separate least-privilege application account on an internal network. Only the frontend and API are published, bound to loopback. The worker receives MongoDB connection settings without the API signing or collector secrets. A root `.dockerignore` keeps `.env`, virtual environments, and dependencies out of the build context. The Compose setup is for local development and demonstration; remote use needs TLS, managed secrets, backup/restore procedures, and appropriate network policy. Tenant isolation is an application boundary and still needs dedicated adversarial tests and review. Enterprise deployment requirements and gaps are tracked in [ENTERPRISE_ROADMAP.md](ENTERPRISE_ROADMAP.md).
