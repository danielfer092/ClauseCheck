"""Structured JSON logging and mandatory secret/credential redaction filter."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Final

_REDACTION_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (
        re.compile(
            r"([A-Za-z0-9_]*(?:API_KEY|API_TOKEN|SECRET|PASSWORD|TOKEN)\s*[=:]\s*)([^\s,;\"']+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(Bearer\s+)([^\s,;\"']+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(X-API-Key\s*:\s*)([^\s,;\"']+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b(?:AIza[0-9A-Za-z_-]{10,}|gsk_[0-9A-Za-z_-]{10,}|sk-[0-9A-Za-z_-]{10,})\b"),
        "[REDACTED]",
    ),
    (
        re.compile(r"(postgresql(?:\+[a-z0-9_]+)?://[^:\s/@]+:)([^@\s/]+)(@)", re.IGNORECASE),
        r"\1[REDACTED]\3",
    ),
)


def redact_sensitive_text(text: str) -> str:
    """Scrub API keys, bearer/header tokens, and credentialed database URIs."""
    sanitized = text
    for pattern, replacement in _REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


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
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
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
