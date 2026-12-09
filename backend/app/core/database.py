"""MongoDB client helpers for BLACKSIGNAL."""

from pymongo import AsyncMongoClient

from backend.app.core.config import get_settings


def create_mongo_client() -> AsyncMongoClient:
    """Create an async MongoDB client using environment-based settings."""

    settings = get_settings()
    return AsyncMongoClient(
        settings.mongodb_uri.get_secret_value(),
        serverSelectionTimeoutMS=3000,
    )


async def ping_mongodb(client: AsyncMongoClient) -> None:
    """Raise a PyMongo error if MongoDB cannot be reached."""

    await client.admin.command({"ping": 1})