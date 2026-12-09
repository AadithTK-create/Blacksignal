"""Fail-closed tenant-scoped MongoDB access for request handlers."""

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any

from fastapi import HTTPException
from pymongo.collection import Collection

from backend.app.core.config import get_settings


_GLOBAL_COLLECTIONS: set[str] = set()
_UNSCOPED_AGGREGATION_STAGES = {
    "$changeStream",
    "$geoNear",
    "$graphLookup",
    "$lookup",
    "$merge",
    "$out",
    "$search",
    "$searchMeta",
    "$unionWith",
    "$vectorSearch",
}


async def get_collector_tenant_id(raw_database: Any, collector_key: str) -> str:
    """Resolve an active collector key to exactly one active organization."""

    legacy_key = get_settings().collector_api_key.get_secret_value()
    if len(legacy_key) >= 32 and hmac.compare_digest(collector_key, legacy_key):
        tenant_id = "default"
    else:
        key_hash = hashlib.sha256(collector_key.encode()).hexdigest()
        now = datetime.now(timezone.utc)
        credential = await raw_database.collector_credentials.find_one(
            {
                "active": True,
                "$or": [
                    {"key_hash": key_hash},
                    {
                        "previous_key_hash": key_hash,
                        "previous_valid_until": {"$gt": now},
                    },
                ],
            },
            {"_id": 1, "tenant_id": 1},
        )
        if credential is None or not isinstance(credential.get("tenant_id"), str):
            raise HTTPException(status_code=401, detail="Invalid collector credentials")
        tenant_id = credential["tenant_id"]
        await raw_database.collector_credentials.update_one(
            {"_id": credential["_id"], "active": True},
            {"$set": {"last_used_at": now}},
        )

    organization = await raw_database.organizations.find_one(
        {"_id": tenant_id, "active": True}, {"_id": 1}
    )
    if organization is None:
        raise HTTPException(status_code=401, detail="Invalid collector credentials")
    return tenant_id


def _scope_filter(query: Mapping[str, Any] | None, tenant_id: str) -> dict[str, Any]:
    """Conjoin tenant scope without allowing caller filters to override it."""

    return {"$and": [{"tenant_id": tenant_id}, dict(query or {})]}


def tenant_record_id(tenant_id: str, source_id: str) -> str:
    """Create a stable MongoDB ID from a tenant and source-system identifier."""

    return hashlib.sha256(f"{tenant_id}:{source_id}".encode()).hexdigest()


def _scope_update(update: Mapping[str, Any], tenant_id: str) -> dict[str, Any]:
    """Protect tenant ownership in both operator and replacement updates."""

    result = {key: value.copy() if isinstance(value, dict) else value for key, value in update.items()}
    if any(key.startswith("$") for key in result):
        for operator in ("$set", "$setOnInsert"):
            if isinstance(result.get(operator), dict):
                result[operator].pop("tenant_id", None)
        if isinstance(result.get("$unset"), dict):
            result["$unset"].pop("tenant_id", None)
        if isinstance(result.get("$set"), dict):
            result["$set"]["tenant_id"] = tenant_id
        else:
            result.setdefault("$setOnInsert", {})["tenant_id"] = tenant_id
        return result
    result["tenant_id"] = tenant_id
    return result


def _has_unscoped_stage(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(
            key in _UNSCOPED_AGGREGATION_STAGES or _has_unscoped_stage(child)
            for key, child in value.items()
        )
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return any(_has_unscoped_stage(child) for child in value)
    return False


class TenantScopedCollection:
    """Narrow wrapper that injects a tenant predicate into common MongoDB operations."""

    def __init__(self, collection: Collection[Any], tenant_id: str) -> None:
        self._collection = collection
        self._tenant_id = tenant_id

    def find(self, filter: Mapping[str, Any] | None = None, *args: Any, **kwargs: Any) -> Any:
        return self._collection.find(_scope_filter(filter, self._tenant_id), *args, **kwargs)

    async def find_one(
        self, filter: Mapping[str, Any] | None = None, *args: Any, **kwargs: Any
    ) -> Any:
        return await self._collection.find_one(_scope_filter(filter, self._tenant_id), *args, **kwargs)

    async def count_documents(
        self, filter: Mapping[str, Any] | None = None, *args: Any, **kwargs: Any
    ) -> int:
        return await self._collection.count_documents(
            _scope_filter(filter, self._tenant_id), *args, **kwargs
        )

    async def insert_one(self, document: Mapping[str, Any], *args: Any, **kwargs: Any) -> Any:
        row = dict(document)
        row["tenant_id"] = self._tenant_id
        return await self._collection.insert_one(row, *args, **kwargs)

    async def insert_many(self, documents: Sequence[Mapping[str, Any]], *args: Any, **kwargs: Any) -> Any:
        rows = []
        for document in documents:
            row = dict(document)
            row["tenant_id"] = self._tenant_id
            rows.append(row)
        return await self._collection.insert_many(rows, *args, **kwargs)

    async def update_one(
        self,
        filter: Mapping[str, Any],
        update: Mapping[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        return await self._collection.update_one(
            _scope_filter(filter, self._tenant_id),
            _scope_update(update, self._tenant_id),
            *args,
            **kwargs,
        )

    async def update_many(
        self,
        filter: Mapping[str, Any],
        update: Mapping[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        return await self._collection.update_many(
            _scope_filter(filter, self._tenant_id),
            _scope_update(update, self._tenant_id),
            *args,
            **kwargs,
        )

    async def replace_one(
        self,
        filter: Mapping[str, Any],
        replacement: Mapping[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        row = dict(replacement)
        row["tenant_id"] = self._tenant_id
        return await self._collection.replace_one(
            _scope_filter(filter, self._tenant_id), row, *args, **kwargs
        )

    async def delete_one(self, filter: Mapping[str, Any], *args: Any, **kwargs: Any) -> Any:
        return await self._collection.delete_one(
            _scope_filter(filter, self._tenant_id), *args, **kwargs
        )

    async def delete_many(self, filter: Mapping[str, Any], *args: Any, **kwargs: Any) -> Any:
        return await self._collection.delete_many(
            _scope_filter(filter, self._tenant_id), *args, **kwargs
        )

    async def find_one_and_update(
        self,
        filter: Mapping[str, Any],
        update: Mapping[str, Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        return await self._collection.find_one_and_update(
            _scope_filter(filter, self._tenant_id),
            _scope_update(update, self._tenant_id),
            *args,
            **kwargs,
        )

    async def find_one_and_delete(
        self, filter: Mapping[str, Any], *args: Any, **kwargs: Any
    ) -> Any:
        return await self._collection.find_one_and_delete(
            _scope_filter(filter, self._tenant_id), *args, **kwargs
        )

    async def distinct(self, key: str, filter: Mapping[str, Any] | None = None, **kwargs: Any) -> list[Any]:
        return await self._collection.distinct(
            key, _scope_filter(filter, self._tenant_id), **kwargs
        )

    def aggregate(self, pipeline: Sequence[Mapping[str, Any]], *args: Any, **kwargs: Any) -> Any:
        if _has_unscoped_stage(pipeline):
            raise ValueError("Aggregation stage requires an explicitly tenant-aware repository")
        scoped = [{"$match": {"tenant_id": self._tenant_id}}, *pipeline]
        return self._collection.aggregate(scoped, *args, **kwargs)


class TenantScopedDatabase:
    """Database facade that scopes every collection accessed by an application route."""

    def __init__(self, database: Any, tenant_id: str) -> None:
        if not tenant_id:
            raise ValueError("A tenant ID is required for scoped database access")
        self._database = database
        self.tenant_id = tenant_id

    def __getattr__(self, name: str) -> Any:
        collection = self._database[name]
        if name in _GLOBAL_COLLECTIONS:
            return collection
        return TenantScopedCollection(collection, self.tenant_id)

    def __getitem__(self, name: str) -> Any:
        return getattr(self, name)
