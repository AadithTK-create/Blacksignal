# Setup and operating guide

## Local Windows setup

1. Install Python 3.12+, Node.js 26+, and MongoDB Community Server. Start the MongoDB Windows service and confirm that `mongosh` can connect.

The project Docker backend targets Python 3.12. The current verification environment runs Python 3.13.5; unit and API smoke checks pass there, but production deployment should use the pinned container runtime or the documented Python 3.12 environment.
2. From the repository root, copy `.env.example` to `.env`. Generate a random value of at least 32 characters for `BLACKSIGNAL_JWT_SECRET` and keep `.env` private. `BLACKSIGNAL_COLLECTOR_API_KEY` is an optional legacy key scoped only to the `default` organization; organization administrators can issue separate keys in Settings.
3. Create and activate the Python environment, then install the pinned API requirements:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r backend\requirements-dev.txt
   ```

If you are upgrading an existing BLACKSIGNAL database, first take a backup, then review and apply the one-time tenant migration before starting the updated API:

   ```powershell
   python scripts\migrate_to_tenants.py
   python scripts\migrate_to_tenants.py --apply
   ```

4. Create the first administrator using the secure prompt, then start the API:

   ```powershell
   python scripts\create_admin.py
   uvicorn backend.app.main:app --reload --port 8000
   ```

For a fresh database, `create_admin.py` creates the `default` organization and its first administrator. To provision another organization with its own administrator, run `python scripts\create_tenant.py` and enter its slug, name, and credentials. Analysts must enter that organization slug at sign-in.

5. In a second PowerShell window install and start the frontend:

   ```powershell
   cd frontend
   npm ci
   npm run dev
   ```

6. Browse to <http://localhost:3000> and sign in. The API health endpoint is <http://localhost:8000/api/v1/health>.

The API also exposes `/api/v1/health/live` for process liveness and `/api/v1/health/ready` for MongoDB plus event-worker readiness. The existing `/api/v1/health` path is a readiness-compatible alias. Startup now stops if MongoDB or required index initialization fails. Run the tenant migration before starting the updated app against an existing database.

For production, set `BLACKSIGNAL_ENVIRONMENT=production`, replace the JWT example secret, use authenticated MongoDB credentials, and provide explicit HTTPS values in `BLACKSIGNAL_CORS_ORIGINS`. Do not use the local Compose setup as a production deployment; see [ENTERPRISE_ROADMAP.md](ENTERPRISE_ROADMAP.md) for the additional controls still required.

## Organization single sign-on (OIDC)

OIDC supports one identity provider and one configured organization per deployment. In the provider console, register the exact callback URL from `BLACKSIGNAL_OIDC_CALLBACK_URL` (for local development: `http://localhost:8000/api/v1/auth/sso/callback`; production must use HTTPS). Set `BLACKSIGNAL_OIDC_DISCOVERY_URL` to the provider's OpenID Connect discovery document, `BLACKSIGNAL_OIDC_CLIENT_ID`, `BLACKSIGNAL_OIDC_CLIENT_SECRET`, and a separate random `BLACKSIGNAL_OIDC_STATE_SECRET` of at least 32 characters. Set `BLACKSIGNAL_OIDC_ORGANIZATION_SLUG` to the organization slug and ensure its frontend origin appears in `BLACKSIGNAL_CORS_ORIGINS`.

Keep `BLACKSIGNAL_AUTH_MODE=local` to offer both SSO and local password sign-in. Set it to `oidc` to disable password sign-in. Provision each user through an organization administrator first, with the same email address the identity provider supplies as verified; their BLACKSIGNAL role remains the locally assigned role. Configure MFA and account lifecycle policy at the identity provider. The first successful SSO sign-in links that verified email to the user's provider subject. A live provider flow still needs validation against the organization's actual IdP configuration.

This MVP does not yet include multi-provider/group-to-role mapping or provider single logout. Keep a separately controlled administrator account and test the provider callback in a staging deployment before switching an organization to OIDC-only mode.

## Docker Compose setup

Docker Desktop must be installed and running. Configure the JWT secret, MongoDB root credentials, and distinct application database credentials in `.env`; the legacy collector key is optional. Use alphanumeric MongoDB passwords of at least 32 characters because Compose interpolates the application password into a Mongo connection URI. The `database/init-mongo.js` script creates a `readWrite` account for the BLACKSIGNAL database; the API does not use the Mongo root credential. Mongo initialization runs only when the Mongo data volume is empty. Start the stack and create the initial application administrator:

```powershell
docker compose up --build -d
docker compose exec backend python /app/create_admin.py
```

For a new volume, use the commands above. Before deploying the updated stack against an existing volume, take a backup and run the migration before starting the API:

```powershell
docker compose run --build --rm backend python /app/migrate_to_tenants.py
docker compose run --build --rm backend python /app/migrate_to_tenants.py --apply
docker compose up --build -d
```

Compose runs the API and event worker as separate services. The API health check waits for MongoDB and a fresh worker heartbeat, and the frontend waits for the API to become healthy. To run multiple competing workers for local load experiments, use `docker compose up --build -d --scale event-worker=3`; MongoDB leases coordinate event claims. This development topology does not replace production broker, TLS, backup, or monitoring configuration.

New organizations can be provisioned with `docker compose exec backend python /app/create_tenant.py`.

View service status and logs with `docker compose ps` and `docker compose logs -f backend frontend`. Stop without deleting persistent data using `docker compose down`. The named `mongodb_data` volume remains. Removing that volume permanently deletes the database; export/backup data before doing so.

## First-use workflow

- Create assets with the asset inventory form before installing collectors if you want per-asset criticality to affect risk scoring.
- Create an organization-scoped collector credential in Settings and set it as `BLACKSIGNAL_COLLECTOR_API_KEY` on the collector host. See `collectors/README.md` for Windows and Linux commands, checkpoint behavior, and transport requirements.
- Review new alerts and use the evidence links to inspect normalized and raw event views. The current detection engine focuses on authentication patterns.
- Assign an analyst and update alert/incident status. Incidents support analyst notes, a chronological timeline, and required resolution/closure detail.
- Generate a PDF from Reports. A simulated-data banner is included when the incident contains imported demo events.
- To explore the dashboard without collectors, an administrator can explicitly import simulated records. They remain marked as simulated and are reported separately.

## Optional AI configuration

Leave `BLACKSIGNAL_OPENAI_API_KEY` blank for local-only operation. To enable assistant requests, set the key and a supported model ID in `.env`, then restart the API. An analyst must click Ask on an incident detail page; the application does not send data in the background. It excludes raw log payloads, note content, usernames, hostnames, and IP addresses. Provider availability or a missing key does not affect the rest of the application. Review outputs against the original incident evidence.

## Verification commands

```powershell
.\.venv\Scripts\python.exe -m pytest -q
python scripts\verify_api.py
cd frontend
npm run lint
npm test
npm run build
```

The API smoke script uses a uniquely named temporary database, seeds two organizations to check cross-tenant boundaries, and drops only that database when it finishes. It needs connectivity to the configured MongoDB instance and permission to launch a local API process.
