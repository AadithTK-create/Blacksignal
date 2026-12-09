"""FastAPI entry point for the BLACKSIGNAL backend."""

from contextlib import asynccontextmanager
import asyncio
import logging
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError
from starlette.middleware.sessions import SessionMiddleware

from backend.app.api.alerts import router as alerts_router
from backend.app.api.assistant import router as assistant_router
from backend.app.api.assets import router as assets_router
from backend.app.api.auth import router as auth_router
from backend.app.api.dashboard import router as dashboard_router
from backend.app.api.collector_credentials import router as collector_credentials_router
from backend.app.api.demo import router as demo_router
from backend.app.api.events import router as events_router
from backend.app.api.health import router as health_router
from backend.app.api.incidents import router as incidents_router
from backend.app.api.operations import router as operations_router
from backend.app.api.reports import router as reports_router
from backend.app.api.threat_intelligence import router as threat_intelligence_router
from backend.app.core.config import get_settings
from backend.app.core.database import create_mongo_client, ping_mongodb
from backend.app.core.logging_config import configure_logging
from backend.app.core.request_context import RequestContextMiddleware
from backend.app.services.event_worker import run_event_worker

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)


async def _ensure_indexes(database: object) -> None:
    """Create indexes used for uniqueness, event searches, and time-ordered views."""
    assets = database["assets"]
    asset_indexes = await assets.index_information()
    legacy_hostname_index = asset_indexes.get("hostname_1")
    if (
        legacy_hostname_index is not None
        and legacy_hostname_index.get("key") == [("hostname", 1)]
        and legacy_hostname_index.get("unique") is True
    ):
        await assets.drop_index("hostname_1")
        logger.info("Removed legacy global asset hostname index")

    indexes = [
        ("organizations", "slug_1", "slug", {"unique": True}),
        ("collector_credentials", "key_hash_1", "key_hash", {"unique": True}),
        ("collector_credentials", "tenant_created", [("tenant_id", 1), ("created_at", -1)], {}),
        ("users", "tenant_username", [("tenant_id", 1), ("username", 1)], {"unique": True}),
        ("users", "tenant_email", [("tenant_id", 1), ("email", 1)], {"unique": True, "partialFilterExpression": {"email": {"$type": "string"}}}),
        ("users", "tenant_oidc_subject", [("tenant_id", 1), ("oidc_subject", 1)], {"unique": True, "partialFilterExpression": {"oidc_subject": {"$type": "string"}}}),
        ("assets", "tenant_hostname", [("tenant_id", 1), ("hostname", 1)], {"unique": True}),
        ("events", "tenant_timestamp", [("tenant_id", 1), ("timestamp", -1)], {}),
        (
            "events",
            "tenant_source_id",
            [("tenant_id", 1), ("source_event_id", 1)],
            {
                "unique": True,
                "partialFilterExpression": {
                    "tenant_id": {"$type": "string"},
                    "source_event_id": {"$type": "string"},
                },
            },
        ),
        ("events", "tenant_host_user_timestamp", [("tenant_id", 1), ("hostname", 1), ("username", 1), ("timestamp", -1)], {}),
        ("events", "tenant_event_type_timestamp", [("tenant_id", 1), ("event_type", 1), ("timestamp", -1)], {}),
        ("events", "processing_next_ingested", [("processing_status", 1), ("next_attempt_at", 1), ("ingested_at", 1)], {}),
        ("events", "processing_lease", [("processing_status", 1), ("lease_expires_at", 1)], {}),
        ("alerts", "tenant_dedupe", [("tenant_id", 1), ("dedupe_key", 1)], {"unique": True}),
        ("alerts", "tenant_status_timestamp", [("tenant_id", 1), ("status", 1), ("timestamp", -1)], {}),
        ("incidents", "tenant_status_updated", [("tenant_id", 1), ("status", 1), ("updated_at", -1)], {}),
        ("audit_logs", "tenant_timestamp", [("tenant_id", 1), ("timestamp", -1)], {}),
        ("rate_limits", "expires_at", [("expires_at", 1)], {"expireAfterSeconds": 0}),
        ("collectors", "tenant_last_seen", [("tenant_id", 1), ("last_seen", -1)], {}),
        ("threat_indicators", "tenant_type_assessment", [("tenant_id", 1), ("indicator_type", 1), ("assessment", 1)], {}),
        ("detection_rules", "tenant_rule_id", [("tenant_id", 1), ("rule_id", 1)], {"unique": True}),
    ]
    for collection_name, index_name, keys, options in indexes:
        try:
            await database[collection_name].create_index(keys, **options)
        except PyMongoError as exc:
            logger.error(
                "MongoDB index initialization failed collection=%s index=%s error_type=%s error_code=%s",
                collection_name,
                index_name,
                type(exc).__name__,
                getattr(exc, "code", None),
            )
            raise


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the MongoDB client on startup and close it during shutdown."""

    client: AsyncMongoClient = create_mongo_client()
    database = client[settings.mongodb_database]
    app.state.mongo_client = client
    app.state.mongo_database = database
    try:
        await ping_mongodb(client)
        await _ensure_indexes(database)
        logger.info("MongoDB connected; application indexes are ready")
    except PyMongoError as exc:
        logger.error("MongoDB initialization failed (%s); refusing to start", type(exc).__name__)
        await client.close()
        raise RuntimeError("MongoDB must be available and initialized before BLACKSIGNAL starts") from None
    worker = (
        asyncio.create_task(run_event_worker(database), name="blacksignal-event-worker")
        if settings.event_worker_enabled
        else None
    )
    try:
        yield
    finally:
        if worker:
            worker.cancel()
            try:
                await worker
            except asyncio.CancelledError:
                pass
        await client.close()
        logger.info("MongoDB client closed")


app = FastAPI(
    title=settings.app_name,
    summary="Security monitoring and incident investigation platform",
    version="0.1.0",
    description="BLACKSIGNAL backend API for authorized defensive monitoring.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Collector-Key", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
)
if settings.oidc_enabled:
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.oidc_state_secret.get_secret_value(),
        session_cookie="blacksignal_oidc_state",
        max_age=600,
        same_site="lax",
        https_only=settings.is_production,
    )
app.add_middleware(RequestContextMiddleware)

for api_router in (
    health_router,
    auth_router,
    collector_credentials_router,
    dashboard_router,
    demo_router,
    events_router,
    alerts_router,
    assistant_router,
    incidents_router,
    assets_router,
    operations_router,
    threat_intelligence_router,
    reports_router,
):
    app.include_router(api_router)


@app.get("/", tags=["service"])
async def read_root() -> dict[str, str]:
    """Identify the running service."""

    return {"application": settings.app_name, "status": "running"}
