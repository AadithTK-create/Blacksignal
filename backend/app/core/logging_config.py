"""Consistent, privacy-conscious logging configuration."""

import logging

from backend.app.core.request_context import request_id_context


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_context.get()
        return True


def configure_logging(level: str) -> None:
    """Configure standard output logging without printing configuration values."""

    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s request_id=%(request_id)s: %(message)s",
    )
    for handler in logging.getLogger().handlers:
        handler.addFilter(_RequestIdFilter())
