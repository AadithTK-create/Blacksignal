# BLACKSIGNAL — Development checklist

This checklist reflects the code in the repository and checks that have actually run. Optional integrations and environment-specific deployment checks are called out separately instead of being reported as verified.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 1 | Project structure, Git, README, baseline | Implemented; an initial Git commit remains a maintainer decision. |
| 2 | Python, FastAPI, settings, logging | Implemented and imported by the API smoke run. |
| 3 | MongoDB lifecycle, indexes, health | Implemented; local MongoDB health passed in the API smoke run. |
| 4 | Next.js, TypeScript, Tailwind, application shell | Implemented; lint and optimized build pass. |
| 5 | Login, password hashes, session validation, RBAC | Central role-to-permission policy and administrator user activation controls implemented; account status changes invalidate sessions and are exercised by the isolated API verifier. |
| 6 | Asset inventory | Create, search, update, delete, details, event history, and criticality implemented. |
| 7–8 | Event ingestion and normalization | Collector-key protected batch API, bounded validation, UTC timestamps, deduplication, raw evidence, source and collector health implemented. |
| 9 | Detection engine | Eight rule IDs cover authentication, Windows security changes, lab-tagged Sysmon, and local suspicious-IP cache matches. Organization administrators can toggle shipped rules with optimistic versions, embedded change history, central audit records, and worker enforcement; the isolated API verifier passes these flows. |
| 10–11 | Alerts and correlation | Alert evidence, status, assignment, dedupe, and explainable 24-hour asset/user correlation implemented. |
| 12 | Incident management | Workflow status, assignment, notes, timeline, related alerts, resolution fields implemented. |
| 13 | Risk scoring | Bounded deterministic score and factor explanation implemented. |
| 14 | MITRE ATT&CK | Supported rule mappings are returned with alert details and displayed in alert investigation views. |
| 15 | SOC dashboard | Persisted event/alert trends, risk and severity summaries, affected assets, detection activity, incidents, collector health, and simulated-data notice implemented. |
| 16 | Event explorer | Literal search, source/host/user/type/severity/time filters, detail views, and bounded pagination implemented. |
| 17 | Incident timeline | Chronological event and analyst workflow timeline implemented on incident detail pages. |
| 18 | Threat intelligence | Local IP/domain/hash cache and IP-match detection implemented; external providers remain optional and off. |
| 19 | AI assistant | Optional Responses API integration and incident assistant UI implemented; no key means disabled. Evidence projection is tested; a live provider request has not been made. |
| 20 | PDF reporting | Incident report generation with evidence references, timeline, risk, notes, and simulated-data notice implemented. |
| 21 | Audit logging | Security-relevant actions are append-only through application routes; read-only audit query available. |
| 22 | Tests and security checks | 24 Python unit tests pass; 5 frontend client tests pass; frontend lint passes. The Mongo-backed isolated API verifier passes authentication, permissions, representative two-organization isolation, versioned rule controls, ingestion, detections, and workflows. Live collectors still require platform-specific verification. |
| 23 | Docker | Non-root app images, authenticated MongoDB, app-only DB account, loopback ports, and secret-excluding build context configured. Docker runtime verification is pending because Docker is not installed in the current environment. |
| 24 | Documentation and portfolio | README, API, architecture, setup, detection, collector, and portfolio documentation are present. Screenshots and public-repository cleanup are maintainer follow-up. |
| 25 | Organization isolation | Tenant-scoped data-access facade, organization-bound sessions, collector keys, provisioning CLI, and migration tooling implemented. Representative cross-tenant assets, events, alerts, incidents, reports, audit search, writes, and collector-key checks pass against an isolated two-organization MongoDB test database; full route/path coverage and independent review remain open. |
| 26 | Durable event processing | Persist-before-acknowledgement queue, separately deployable MongoDB-lease worker, lease renewal, bounded retries, dead-letter review/retry, per-tenant admission backpressure, queue dashboard, heartbeat readiness, and Compose startup health gates implemented. Capacity preflight is not a strict concurrent quota. Compose runtime and restart behavior remain unverified because Docker is unavailable here. |
| 27 | Permission policy | Named role-to-permission registry applied across API routes; analyst, read-only, and admin policy regression cases pass along with API role checks. |
| 28 | Detection configuration | Per-organization enabled state, optimistic config versions, embedded change history, central audit, admin UI, and worker enforcement implemented and exercised by the isolated API verifier. |
| 29 | Event schema evolution | Ingestion accepts schema version 1 only; unsupported versions are rejected and the migration backfills version 1 for existing records. |
| 30 | Continuous integration | GitHub Actions runs backend unit tests and frontend lint, tests, and production build on pushes, pull requests, and manual dispatch. Workflow execution on GitHub is pending. |
| 31 | Collector credential rotation | Organization admins can atomically rotate a key with a one-hour overlap, expose the replacement once, expire the prior key, and revoke both immediately. Isolated API verification covers tenant boundaries and the rotation lifecycle. |
| 32 | User account lifecycle | Administrators can deactivate/reactivate organization users; deactivation invalidates existing sessions, self-deactivation is rejected, and a leased per-organization lock protects the active-admin invariant. API verification covers deactivation, login denial, session invalidation, reactivation, and read-only denial. |
| 33 | OIDC single sign-on | Optional discovery-backed authorization-code flow, validated ID tokens, state/nonce, PKCE S256, verified-email account linking, OIDC-only password shutoff, and login UI are implemented. Provider-backed login and identity-provider MFA remain unverified until an IdP is configured. |

The current enterprise-oriented foundation adds fail-closed MongoDB startup, deployment configuration validation, separate liveness/readiness endpoints, request IDs/security headers, shared MongoDB-backed rate limits, and application-level organization isolation. See [ENTERPRISE_ROADMAP.md](ENTERPRISE_ROADMAP.md) for remaining capability work and production acceptance gates.

## Detection catalog

- `BS-AUTH-001` — at least five failures for one account/host in 10 minutes.
- `BS-AUTH-002` — a success after at least three failures for one account/host in 15 minutes.
- `BS-AUTH-003` — a success from a new source address after a baseline of ten prior successful logins within 30 days.
- `BS-WIN-001` — Windows group membership additions (event IDs 4728, 4732, 4756).
- `BS-WIN-002` — Windows audit policy change (event ID 4719).
- `BS-WIN-003` — Windows Security log clear (event ID 1102).
- `BS-LAB-001` — an explicit `lab_suspicious_process` Sysmon triage tag; not a malware verdict.
- `BS-INTEL-001` — exact source-IP match against a local indicator labeled suspicious.

## Verified commands

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\verify_api.py
cd frontend
npm run lint
npm test
npm run build
```

The API smoke test creates and removes only its uniquely named test database. Do not commit `.env` or real collected event data. Use authorized systems only.
