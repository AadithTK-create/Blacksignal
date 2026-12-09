"""Validated schemas shared by BLACKSIGNAL API modules."""

from datetime import datetime, timezone
import json
import re
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


Severity = Literal["low", "medium", "high", "critical"]


class EventIn(BaseModel):
    """Version-1 accepted event format; raw source evidence is preserved verbatim."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=128)
    schema_version: Literal[1] = 1
    timestamp: datetime
    hostname: str = Field(min_length=1, max_length=255)
    host_id: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=256)
    source: Literal["windows_event", "sysmon", "linux_auth", "json"]
    category: str = Field(min_length=1, max_length=80)
    event_type: str = Field(min_length=1, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    process_name: str | None = Field(default=None, max_length=512)
    severity: Severity = "low"
    raw_event: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=50)
    simulated: bool = False

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime) -> datetime:
        """Convert aware timestamps to UTC; treat naive collector timestamps as UTC."""

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @field_validator("event_type", "category")
    @classmethod
    def normalize_event_labels(cls, value: str) -> str:
        """Use consistent lowercase, underscore-separated event labels."""

        return "_".join(value.lower().split())

    @field_validator("hostname")
    @classmethod
    def normalize_event_hostname(cls, value: str) -> str:
        return value.lower().strip()

    @field_validator("raw_event")
    @classmethod
    def bound_raw_event_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Bound preserved source evidence to reduce accidental oversized ingestion."""

        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > 128 * 1024:
            raise ValueError("raw_event must be 128 KiB or smaller")
        return value


class AssetIn(BaseModel):
    """Asset inventory write schema."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    operating_system: str = Field(min_length=1, max_length=120)
    device_type: str = Field(default="server", max_length=80)
    environment: str = Field(default="unknown", max_length=80)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    owner: str | None = Field(default=None, max_length=256)
    monitoring_status: Literal["active", "inactive", "unknown"] = "unknown"

    @field_validator("hostname")
    @classmethod
    def normalize_hostname(cls, value: str) -> str:
        return value.lower().strip()


class StatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=40)


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "closed"]
    resolution: str | None = Field(default=None, max_length=5000)
    closure_reason: str | None = Field(default=None, max_length=500)


class AssignmentUpdate(BaseModel):
    assigned_analyst: str | None = Field(default=None, max_length=256)


class DetectionRuleUpdate(BaseModel):
    """Optimistic, auditable enablement update for one shipped detection rule."""

    enabled: bool
    expected_version: int = Field(ge=0)


class NoteIn(BaseModel):
    content: str = Field(min_length=1, max_length=5000)


class AssistantRequest(BaseModel):
    """Allow an analyst to choose an evidence-grounded advisory output."""

    task: Literal["summary", "investigation_steps", "report_draft", "mitre_explanation"]


class IndicatorIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    indicator_type: Literal["ip", "domain", "hash"]
    value: str = Field(min_length=1, max_length=255)
    assessment: Literal["suspicious", "benign"]
    source: str = Field(min_length=1, max_length=120)
    confidence: int = Field(ge=0, le=100)
    notes: str | None = Field(default=None, max_length=1000)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)
    role: Literal["admin", "analyst", "readonly"] = "analyst"
    email: str | None = Field(default=None, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_and_validate_email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        normalized = value.strip().lower()
        local, separator, domain = normalized.partition("@")
        if (
            not separator
            or not local
            or not domain
            or "." not in domain
            or len(local) > 64
            or not re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not re.fullmatch(r"[a-z0-9-]+", label)
                for label in domain.split(".")
            )
            or any(character.isspace() for character in normalized)
        ):
            raise ValueError("A valid email address is required")
        return normalized


class UserStatusUpdate(BaseModel):
    """Administrator-controlled account activation state."""

    active: bool


class LoginIn(BaseModel):
    organization_slug: str = Field(default="default", min_length=1, max_length=63, pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$|^[a-z0-9]$")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class CollectorCredentialIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    label: str = Field(min_length=2, max_length=80)


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=100)
