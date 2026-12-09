# BLACKSIGNAL — Enterprise-oriented roadmap

## Current position

BLACKSIGNAL is a self-hosted SOC application baseline for learning and authorized defensive monitoring. “Enterprise-oriented” describes the direction of this roadmap, not a claim that the current release is enterprise-ready or certified. A single-provider, single-organization OIDC login path is implemented, but production IdP integration and MFA policy have not been exercised. The platform still lacks high availability, a dedicated streaming broker, and disaster recovery automation. Tenant isolation is implemented in the application data-access boundary; representative two-organization API isolation checks pass, while full route and background-path coverage plus independent review remain required before production use.

## Implemented in this increment: operational, security, and ingestion foundation

- The API refuses to start if MongoDB connectivity or required index initialization fails.
- Liveness (`GET /api/v1/health/live`) is separate from readiness (`GET /api/v1/health/ready`). The existing `/api/v1/health` remains a readiness-compatible alias.
- Readiness requires both MongoDB and a fresh event-worker heartbeat; liveness remains independent of dependencies.
- Production settings require a non-example 32+ character JWT secret, authenticated MongoDB credentials, bounded token lifetime, and explicit HTTPS CORS origins. If the optional legacy collector key is configured, it must also be a distinct non-example 32+ character secret.
- API responses include request correlation IDs and baseline browser security headers. Application log lines carry the request ID and continue to omit credentials and event payloads.
- Login, collector ingestion, and AI request limits use atomic, expiring MongoDB counters shared across API processes; the counters store HMACed keys rather than raw usernames or IP addresses.
- Users select an organization at login; the signed session is bound to that organization. Application collections are accessed through a tenant-scoped MongoDB facade, and indexes include tenant scope for natural-key uniqueness and common queries.
- Focused unit regression cases cover tenant-scoped reads, inserts, replacements, operator updates, and aggregation guardrails. The isolated API smoke verifier seeds two organizations and checks cross-tenant reads, writes, lists, report access, audit search, and collector-key rejection; it passes locally but does not cover every route or background path.
- API routes use a centralized role-to-permission registry for read, investigation, administration, and retry actions; unknown permission names fail during route registration.
- Organization administrators can deactivate or reactivate accounts; token versions immediately revoke existing sessions, self-deactivation is rejected, and a leased per-organization lock serializes active-administrator protection.
- Optional OIDC authorization-code sign-in uses discovery, Authlib ID-token validation, state/nonce, PKCE S256, and verified-email linking to pre-provisioned accounts. OIDC-only mode disables local password sign-in; roles stay local and MFA is delegated to the provider. A live provider flow remains unverified.
- Shipped detection rules can be enabled or disabled per organization by administrators. Updates use expected-version conflict checks, increment configuration versions, write audit events, and are enforced by the event worker.
- Ingested events carry schema version 1; unsupported versions are rejected and existing event rows receive a version backfill from the tenant migration.
- Tenant administrators can issue individually revocable collector keys; the server stores hashes and reveals a generated key only once. The legacy environment key is restricted to the `default` organization.
- Organization collector credentials can be rotated atomically with a one-hour previous-key overlap; key-hash fields are excluded from management responses and rotation actions are audit logged.
- Existing data can be reviewed and assigned to `default` with `scripts/migrate_to_tenants.py`; `scripts/create_tenant.py` provisions another organization and its first admin without cross-organization API access.
- Collector events are durably inserted before the API returns; a separately deployable worker service claims MongoDB leases, retries transient failures up to five attempts, and exposes a dead-letter state with administrator retry. Per-tenant queue capacity returns HTTP 503 with `Retry-After`; dashboard counts show pending, processing, and dead-letter work.
- Worker lease recovery now enforces the attempt ceiling after process crashes and dead-letters expired work that already reached its retry limit.
- The worker publishes a heartbeat; readiness becomes unhealthy when no fresh worker heartbeat is available, while liveness remains dependency-independent.
- GitHub Actions runs backend unit tests plus frontend lint, client tests, and production build for pushes and pull requests; the hosted workflow still needs its first GitHub execution.

## Staged capability plan

### 1. Identity and access control — remaining work

- Complete and independently verify tenant isolation across every route, report, background task, migration, and administrative workflow; current smoke coverage is representative, not exhaustive.
- Expand the initial one-provider/one-organization OIDC mode to organization-managed provider connections; add SAML where required, group-to-role mapping, and API-based organization lifecycle provisioning/deprovisioning. MFA remains an identity-provider policy. Current organization provisioning is a local CLI operation.
- Add organization-configurable permission grants, separation-of-duties controls, and auditable administrative policy; current named permissions are centrally defined in code.

### 2. Durable telemetry ingestion — initial MongoDB-backed queue implemented

- Replace the initial MongoDB-backed queue with a dedicated broker for larger throughput and stronger failure isolation.
- Extend version-1 schema validation into explicit version migration/compatibility workflows; provide automated collector enrollment, delivery health, and policy-controlled fleet management.
- Separate ingestion, detection workers, and web API scaling so spikes do not block analyst workflows.

### 3. Detection and case operations

- Expand the initial tenant-scoped, versioned enable/disable controls into reviewed rule configuration with validation, test fixtures, and safe rollout/rollback.
- Add event retention, evidence access policy, case playbooks, SLA/escalation policy, and safe bulk operations.
- Make correlation and risk scoring explainable, replayable, and measurable against a representative event corpus.

### 4. Production operations and resilience

- Add structured OpenTelemetry traces/metrics, service dashboards, alerting, and SLOs without capturing secrets or raw log payloads.
- Add managed secret injection, TLS termination, MongoDB TLS, backup schedules, restore drills, retention controls, and documented RPO/RTO.
- Create production deployment profiles with network policy, readiness-based rolling upgrades, resource limits, and dependency compatibility pinning.

### 5. Security assurance and governance

- Perform threat modeling, dependency/SBOM and vulnerability scanning, security testing, and an independent review before production use.
- Define evidence retention/deletion, immutable audit export, privacy controls, and any required compliance mapping with qualified reviewers.

## Acceptance gates before production use

1. Tenant-isolation tests demonstrate that every API and background-job path rejects cross-tenant access.
2. SSO lifecycle, MFA policy, role mapping, and emergency access are documented and exercised.
3. Ingestion survives API/worker restarts without silent data loss and exposes retry/dead-letter metrics.
4. Restore drills meet the chosen RPO/RTO; deploy/rollback and key rotation are rehearsed.
5. Security review findings are resolved, operational owners are named, and the production environment is configured with TLS and managed secrets.

Until these gates are met, use the existing local Compose setup only for development/demo. Collect only data from authorized systems and do not treat detections as confirmation of compromise.
