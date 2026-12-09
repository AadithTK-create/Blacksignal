# BLACKSIGNAL

BLACKSIGNAL is a self-hosted security monitoring and incident investigation application for authorized defensive monitoring. It ingests Windows Security and Linux SSH authentication events, normalizes them, applies deterministic detections, and provides an analyst dashboard for alerts, incidents, assets, evidence, and reports.

## What works

- Next.js and TypeScript analyst interface with dashboard, event explorer, alerts, incidents, asset inventory, audit log, reports, and settings.
- FastAPI API with secure password hashing, signed session tokens in HttpOnly cookies, role-based authorization, login throttling, administrator account activation controls, and append-only audit records.
- Optional organization OIDC sign-in with verified-email account linking, state/nonce validation, PKCE, and an OIDC-only mode; MFA policy is delegated to the configured identity provider.
- Centralized permission policy for read-only, investigation, administrative, collector retry, and credential management actions.
- Fail-closed MongoDB startup, liveness and dependency-aware readiness probes, production configuration checks, request correlation IDs, and shared MongoDB-backed rate limits.
- MongoDB event, alert, incident, asset, user, collector, audit, and local threat-indicator storage.
- Organization-scoped analyst sessions, tenant-filtered application data access, and per-organization collector keys with one-hour-overlap rotation and immediate revocation.
- Validated event ingestion, duplicate suppression, UTC normalization, bounded payloads, and collector health tracking.
- Durable-before-acknowledgement MongoDB event queue with leased background processing, bounded retries, dead-letter visibility, administrator retry, and per-organization backpressure.
- Modular detections for repeated failures, success after failures, a new login source after a historical baseline, Windows security-group/audit changes, explicitly lab-tagged Sysmon processes, and local suspicious-IP matches. Alerts include evidence, justified ATT&CK mapping, deduplication, explainable risk, and incident correlation.
- Organization administrators can enable or disable shipped detection rules with version checks and audit records; workers honor each organization's active rule settings.
- Windows Security, Sysmon, and Linux SSH authentication collectors. Each requires an explicitly configured collector key; remote collection requires HTTPS.
- PDF incident reports, local-only threat-indicator lookup, and an administrator-triggered simulated data import. Simulated records are labeled throughout and counted separately.
- Docker Compose deployment for MongoDB, API, independently scalable event worker, and frontend.

This is a functional project baseline for learning and authorized environments. It is not an enterprise SIEM: the collectors cover selected events, the detection catalog is intentionally small, and external threat-intelligence feeds are not enabled. The local threat-intelligence feature only returns previously stored indicators; it makes no external requests. AI is optional and disabled unless configured.

## Architecture

```text
Windows Security / Sysmon ─┐
Linux SSH auth log ──────────┼─> Collectors ─> FastAPI validation/normalization ─> MongoDB
JSON event batches ─────────┘                                      │
                                                   MongoDB event queue / worker
                                                             ├─> Detection rules ─> Alerts
                                                             │                    └─> Incidents
                                                             └─> Dashboard / evidence / PDF reports
```

See [docs/architecture.md](docs/architecture.md), [docs/api.md](docs/api.md), [docs/detections.md](docs/detections.md), and [docs/setup.md](docs/setup.md) for implementation details.

For the enterprise-oriented security and scale roadmap, including current gaps and staged implementation, see [docs/ENTERPRISE_ROADMAP.md](docs/ENTERPRISE_ROADMAP.md). The current repository remains a development/portfolio baseline and is not yet a production enterprise SIEM.

## Local development on Windows

Requirements: Python 3.12+, Node.js 26+, npm, and a running MongoDB instance. Create a local environment file and set two different random secrets of at least 32 characters for the JWT signing key and collector API key. Never commit `.env`.

```powershell
Copy-Item .env.example .env
```

Edit `.env` and replace the example secrets. Then start the API in a PowerShell window:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements-dev.txt
python scripts/create_admin.py
uvicorn backend.app.main:app --reload --port 8000
```

Create the first administrator before starting the API if you prefer; the script provisions the `default` organization and prompts securely for the password. Registration is intentionally not public. See [docs/setup.md](docs/setup.md) for upgrading an existing database and provisioning additional organizations.

In another PowerShell window:

```powershell
cd frontend
npm ci
npm run dev
```

Open <http://localhost:3000>. The API is at <http://localhost:8000>; its interactive schema is at <http://localhost:8000/docs> in development. Sign in with the administrator account created by the bootstrap script. The local backend defaults to MongoDB at `mongodb://127.0.0.1:27017` and database `blacksignal`.

## Docker Compose

Set unique random values for both application secrets and an alphanumeric `MONGO_ROOT_PASSWORD` in `.env`, then run at the project root:

```powershell
docker compose up --build
```

The services are exposed on `127.0.0.1:3000` and `127.0.0.1:8000`. MongoDB has root authentication plus a separate least-privilege BLACKSIGNAL database user, and is only reachable on the Compose network. Compose persists its database in the `mongodb_data` volume. Create the initial administrator with `docker compose exec backend python /app/create_admin.py`. Protect `.env` and back up the volume before moving beyond a disposable development deployment. Put TLS termination and network access controls in front of any remote deployment.

AI assistance is disabled when `BLACKSIGNAL_OPENAI_API_KEY` is blank. To enable it, configure an OpenAI API key and an available model ID in the environment. The assistant only sends bounded incident metadata and normalized event fields after an analyst clicks Ask; raw logs, notes, hostnames, usernames, and IP addresses are excluded. AI responses are advisory and are not saved as incident facts.

## Collectors

For the `default` organization, the legacy `BLACKSIGNAL_COLLECTOR_API_KEY` remains supported. Tenant administrators can also issue individually revocable organization-bound keys from Settings. Configure the selected key in the collector process environment as `BLACKSIGNAL_COLLECTOR_API_KEY`. Collectors read selected Windows Security events, optional Sysmon events, and Linux SSH authentication lines; they retain local checkpoints. Follow [collectors/README.md](collectors/README.md) and only collect logs from systems you are authorized to monitor.

For deterministic walkthroughs, an administrator can import the built-in simulated event batch from the Dashboard. Every generated event, alert, and incident remains marked as simulated.

## Verification

The repository includes backend unit tests, frontend API-client tests, and an isolated API smoke verification script in `scripts/verify_api.py`. The smoke script creates two temporary organizations, starts a local API process, and creates/drops only a uniquely named test database. It covers representative cross-tenant access attempts; it is not a substitute for independent security review. From the repository root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pytest -q
python scripts/verify_api.py
```

Frontend checks:

```powershell
cd frontend
npm run lint
npm test
npm run build
```

## Security notes

- Use separate, unique secrets for session signing and event collection. The application refuses to issue sessions with an undersized JWT key.
- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes. Session cookies are HttpOnly and SameSite Strict, and become Secure in production mode.
- Create users through the administrator workflow; there is no public registration route.
- Collector endpoints are key-protected, rate-limited, and validate batch size and event payload size. Configure HTTPS for any collector connecting over a network.
- Threat-indicator lookups are local only. No event or indicator is sent to an external provider.
- The detection rules are small, transparent examples. Review and tune them for your environment before operational use.

## Project structure

```text
backend/          FastAPI API, data models, detections, and services
collectors/       Windows and Linux authentication event collectors
database/         MongoDB-related project assets
deployment/       Dockerfiles and deployment configuration
docs/             API, architecture, setup, and detection documentation
frontend/         Next.js analyst application
reports/          Report resources
sample_events/    Safe sample event fixtures
scripts/          Administrator bootstrap and API smoke verification
tests/            Cross-component test organization
```

BLACKSIGNAL is intended for education, authorized security monitoring, and defensive security research. Only collect data from systems for which you have explicit authorization.
