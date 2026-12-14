"""Structured JSON logging and mandatory secret/credential redaction filter."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

from infrastructure.observability.scrubber import scrub_text


def _current_otel_trace_id() -> str | None:
    """Return active 32-hex OTel trace ID when available, or None."""
    try:
        from opentelemetry import trace

        span_context = trace.get_current_span().get_span_context()
        if span_context is not None and span_context.is_valid:
            return format(span_context.trace_id, "032x")
    except Exception:
        return None
    return None


def redact_sensitive_text(text: str) -> str:
    """Scrub API keys, JSON-quoted secrets, XML blocks, and credentialed DB URIs."""
    return scrub_text(text)


class LogRedactionFilter(logging.Filter):
    """Logging filter that redacts secrets and DB credentials before log formatting."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_sensitive_text(rendered)
        record.args = ()
        return True


class JsonLogFormatter(logging.Formatter):
    """Structured single-line JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
        trace_id = _current_otel_trace_id()
        if trace_id is not None:
            payload["trace_id"] = trace_id
        return json.dumps(payload, ensure_ascii=False)


def configure_structured_logging(
    *,
    logger_name: str = "clausecheck",
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure a logger with JSON formatting and mandatory LogRedactionFilter."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        handler.addFilter(LogRedactionFilter())
        logger.addHandler(handler)
    else:
        for existing_handler in logger.handlers:
            if not any(isinstance(f, LogRedactionFilter) for f in existing_handler.filters):
                existing_handler.addFilter(LogRedactionFilter())
    if not any(isinstance(f, LogRedactionFilter) for f in logger.filters):
        logger.addFilter(LogRedactionFilter())
    return logger
