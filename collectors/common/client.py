"""Small standard-library HTTP client for the BLACKSIGNAL event ingestion API."""

import json
import os
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


class CollectorTransportError(RuntimeError):
    """A collector request failed without exposing credentials or event content."""


class CollectorClient:
    """Send validated events to a configured BLACKSIGNAL API endpoint."""

    def __init__(self) -> None:
        self.base_url = os.environ.get("BLACKSIGNAL_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
        self.api_key = os.environ.get("BLACKSIGNAL_COLLECTOR_API_KEY", "")
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise CollectorTransportError("BLACKSIGNAL_API_BASE_URL must be a valid HTTP(S) URL")
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise CollectorTransportError("Remote collector endpoints must use HTTPS")
        if len(self.api_key) < 32:
            raise CollectorTransportError("BLACKSIGNAL_COLLECTOR_API_KEY must contain at least 32 characters")

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Send one bounded batch; callers checkpoint source offsets only after success."""

        if not events:
            return {"accepted": 0, "duplicates": 0, "alerts_created": 0}
        if len(events) > 100:
            raise CollectorTransportError("A collector batch may contain at most 100 events")
        body = json.dumps({"events": events}, separators=(",", ":")).encode("utf-8")
        request = Request(
            f"{self.base_url}/api/v1/events/ingest/batch",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Collector-Key": self.api_key,
            },
            method="POST",
        )
        last_error: CollectorTransportError | None = None
        for attempt in range(3):
            try:
                with urlopen(request, timeout=10) as response:
                    return json.loads(response.read().decode("utf-8"))
            except HTTPError as exc:
                status = exc.code
                exc.close()
                last_error = CollectorTransportError(f"Collector API returned HTTP {status}")
                if status not in {429, 500, 502, 503, 504}:
                    raise last_error from None
            except (URLError, TimeoutError, OSError, json.JSONDecodeError):
                last_error = CollectorTransportError("Could not reach the BLACKSIGNAL ingestion API")
            if attempt < 2:
                time.sleep(0.5 * (2**attempt))
        raise last_error or CollectorTransportError("Collector request failed")
