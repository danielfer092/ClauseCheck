"""Canonical fail-closed privacy scrubber and HMAC-SHA256 pseudonymization utilities."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping
from typing import Any, Final, TypeVar

from pydantic import BaseModel, SecretStr

from domain.ports.telemetry import ScrubberChannel

_T = TypeVar("_T")
_MAX_SCRUB_DEPTH: Final[int] = 12

SENSITIVE_KEY_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "api_key",
        "api_token",
        "secret",
        "token",
        "password",
        "passwd",
        "authorization",
        "x-api-key",
        "cookie",
        "set-cookie",
        "dsn",
        "database_url",
        "hmac_key",
        "audit_api_keys_json",
        "sentry_dsn",
        "metrics_token",
    }
)

ALLOWED_NUMERIC_TOKEN_KEYS: Final[frozenset[str]] = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
    }
)

STRIPPED_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "code_excerpts",
        "inline_payload",
        "readme_excerpt",
        "manifest_free_text",
        "module_docstrings",
        "untrusted_context",
        "chunk_content",
        "normative_content",
        "raw_prompt",
        "request_body",
        "body",
        "retrieved_chunks",
        "content",
        "assessment",
        "prefilter_assessment",
        "evidence",
        "system_prompt",
        "user_prompt",
        "chunk_text",
        "policy_text",
    }
)

_XML_NONCE_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"<(untrusted_context|scanned_code)(?:_[A-Za-z0-9]+)?>.*?</\1(?:_[A-Za-z0-9]+)?>",
    re.IGNORECASE | re.DOTALL,
)

_UNCLOSED_XML_NONCE_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"<(?:untrusted_context|scanned_code)(?:_[A-Za-z0-9]+)?(?:>|\b).*\Z",
    re.IGNORECASE | re.DOTALL,
)

_NORMATIVE_CHUNKS_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"PROVIDED\s+ACTIVE\s+NORMATIVE\s+CHUNKS[^\n]*:[\r\n]+.*?"
    r"(?=(?:\r?\n\r?\n(?:PASSIVE\s+UNTRUSTED\s+EVIDENCE|"
    r"CITATION\s+VERIFICATION\s+CORRECTION\s+REQUIRED)\b)|\Z)",
    re.IGNORECASE | re.DOTALL,
)

_CHUNK_ITEM_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"\[Chunk\s+[^\]]+\].*?(?=(?:\r?\n\r?\n|\r?\n\[Chunk\s+|\Z))",
    re.IGNORECASE | re.DOTALL,
)

_ENV_QUOTED_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"(\b(?:[A-Za-z0-9_]*(?:API_KEY|API_TOKEN|SECRET|PASSWORD|PASSWD|TOKEN|HMAC_KEY|"
    r"SENTRY_DSN|DATABASE_URL|API_KEYS_JSON|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|_KEY)|KEY)"
    r"\s*=\s*)([\"'])(?:\\.|(?!\2).)*\2",
    re.IGNORECASE,
)

_JSON_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r'(["\'][A-Za-z0-9_.-]*(?:api_key|api_token|api_keys_json|secret|password|passwd|token|dsn|'
    r"authorization|x-api-key|hmac_key|database_url|cookie|set-cookie)[A-Za-z0-9_.-]*"
    r'["\']\s*:\s*)"([^"]*)"',
    re.IGNORECASE,
)

_SINGLE_QUOTED_DICT_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"(['\"][A-Za-z0-9_.-]*(?:api_key|api_token|api_keys_json|secret|password|passwd|token|dsn|"
    r"authorization|x-api-key|hmac_key|database_url|cookie|set-cookie)[A-Za-z0-9_.-]*"
    r"['\"]\s*:\s*)'([^']*)'",
    re.IGNORECASE,
)

_TEXT_REDACTION_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (
        re.compile(
            r"(\b(?:[A-Za-z0-9_]*(?:API_KEY|API_TOKEN|SECRET|PASSWORD|PASSWD|TOKEN|HMAC_KEY|"
            r"SENTRY_DSN|DATABASE_URL|API_KEYS_JSON|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|_KEY)|KEY)"
            r"\s*[=:]\s*)([^\s,;\"']+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"((?:Authorization\s*:\s*)?(?:Bearer|Basic)\s+)([^\s,;\"']+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"((?:Authorization\s*:\s*)?Digest\s+)([^\r\n]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"((?:Set-)?Cookie\s*:\s*)([^\r\n]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(X-API-Key\s*:\s*)([^\s,;\"']+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"\b(?:AIza[0-9A-Za-z_-]{10,}|gsk_[0-9A-Za-z_-]{10,}|"
            r"sk-lf-[0-9A-Za-z_-]{10,}|sk-[0-9A-Za-z_-]{10,}|lsv2_[0-9A-Za-z_-]{10,})\b"
        ),
        "[REDACTED]",
    ),
    (
        re.compile(r"(postgresql(?:\+[a-z0-9_]+)?://[^:\s/@]+:)([^@\s/]+)(@)", re.IGNORECASE),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(r"(https?://)([^:@\s/]+)(@[^\s/]*sentry[^\s]*)", re.IGNORECASE),
        r"\1[REDACTED]\3",
    ),
)


def _replace_xml_block(match: re.Match[str]) -> str:
    raw = match.group(0).encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"[STRIPPED_XML_BLOCK bytes={len(raw)} sha256={digest}]"


def _replace_normative_block(match: re.Match[str]) -> str:
    raw = match.group(0).encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"[STRIPPED_NORMATIVE_CHUNKS bytes={len(raw)} sha256={digest}]"


def scrub_text(text: str) -> str:
    """Redact credentials, JSON/dict secrets, cookies, DB/Sentry DSNs, chunks, and XML blocks."""
    sanitized = _XML_NONCE_BLOCK_RE.sub(_replace_xml_block, text)
    sanitized = _UNCLOSED_XML_NONCE_BLOCK_RE.sub("[REDACTED_XML_BLOCK]", sanitized)
    sanitized = _NORMATIVE_CHUNKS_BLOCK_RE.sub(_replace_normative_block, sanitized)
    sanitized = _CHUNK_ITEM_BLOCK_RE.sub(_replace_normative_block, sanitized)
    sanitized = _ENV_QUOTED_SECRET_RE.sub(r"\1\2[REDACTED]\2", sanitized)
    sanitized = _JSON_SECRET_RE.sub(r'\1"[REDACTED]"', sanitized)
    sanitized = _SINGLE_QUOTED_DICT_SECRET_RE.sub(r"\1'[REDACTED]'", sanitized)
    for pattern, replacement in _TEXT_REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def summarize_stripped_payload(value: Any) -> dict[str, object]:
    """Summarize stripped code/context/policy payload structurally without raw content."""
    try:
        serialized = json.dumps(value, default=str, ensure_ascii=False)
    except Exception:
        serialized = repr(value)
    encoded = serialized.encode("utf-8", errors="replace")
    item_count = len(value) if isinstance(value, (list, tuple, set, dict)) else 1
    return {
        "stripped": True,
        "payload_bytes": len(encoded),
        "item_count": item_count,
        "sha256": hashlib.sha256(encoded).hexdigest()[:16],
    }


def _is_sensitive_key(key_hint: str | None) -> bool:
    if not key_hint:
        return False
    lowered = key_hint.strip().lower().replace("-", "_")
    return any(token.replace("-", "_") in lowered for token in SENSITIVE_KEY_TOKENS)


def _is_stripped_payload_key(key_hint: str | None) -> bool:
    if not key_hint:
        return False
    lowered = key_hint.strip().lower().replace("-", "_")
    return lowered in STRIPPED_PAYLOAD_KEYS


def scrub_value(
    value: Any,
    *,
    key_hint: str | None = None,
    _depth: int = 0,
    _seen: set[int] | None = None,
) -> Any:
    """Recursively scrub mappings, sequences, strings, and secrets with cycle/depth guards."""
    if _depth >= _MAX_SCRUB_DEPTH:
        return "[TRUNCATED_DEPTH]"

    if _is_stripped_payload_key(key_hint):
        return summarize_stripped_payload(value)

    if (
        key_hint
        and key_hint.strip().lower().replace("-", "_") in ALLOWED_NUMERIC_TOKEN_KEYS
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    ):
        return value

    if _is_sensitive_key(key_hint):
        return "[REDACTED]"

    if value is None or isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, SecretStr):
        return "[REDACTED]"

    if isinstance(value, str):
        return scrub_text(value)

    if isinstance(value, bytes):
        return summarize_stripped_payload(value.decode("utf-8", errors="replace"))

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if isinstance(value, (dict, list, tuple, set, BaseModel)):
        if obj_id in seen:
            return "[CIRCULAR_REF]"
        seen = seen | {obj_id}

    if isinstance(value, BaseModel):
        dumped = value.model_dump(mode="python")
        return {
            str(k): scrub_value(v, key_hint=str(k), _depth=_depth + 1, _seen=seen)
            for k, v in dumped.items()
        }

    if isinstance(value, Mapping):
        return {
            str(k): scrub_value(v, key_hint=str(k), _depth=_depth + 1, _seen=seen)
            for k, v in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [scrub_value(item, key_hint=None, _depth=_depth + 1, _seen=seen) for item in value]

    if isinstance(value, set):
        return [
            scrub_value(item, key_hint=None, _depth=_depth + 1, _seen=seen)
            for item in sorted(value, key=str)
        ]

    return scrub_text(str(value))


def scrub_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Scrub a dictionary/mapping into a new privacy-safe dictionary."""
    return {str(key): scrub_value(val, key_hint=str(key), _depth=0) for key, val in mapping.items()}


def safe_scrub(
    fn: Callable[[Any], _T],
    payload: Any,
    *,
    channel: ScrubberChannel,
    on_drop: Callable[[ScrubberChannel], None] | None = None,
) -> tuple[bool, _T | None]:
    """Execute a scrubbing function fail-closed: drop outbound payload on any error."""
    try:
        return True, fn(payload)
    except Exception:
        if on_drop is not None:
            try:
                on_drop(channel)
            except Exception:
                pass
        return False, None


def pseudonymize_identifier(
    raw_value: str | None,
    *,
    hmac_key: SecretStr | None,
    fallback: str,
) -> str:
    """Deterministically pseudonymize tenant/actor/IP identifiers via dedicated HMAC-SHA256."""
    if raw_value is None:
        return fallback
    cleaned = raw_value.strip()
    if not cleaned:
        return fallback
    if hmac_key is not None and hmac_key.get_secret_value().strip():
        key_bytes = hmac_key.get_secret_value().encode("utf-8")
        return hmac.new(key_bytes, cleaned.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return "dev:" + hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]


class DefaultTextScrubber:
    """Infrastructure adapter implementing TextScrubberPort via canonical scrub_text."""

    def scrub(self, text: str) -> str:
        """Redact secrets, tokens, and untrusted XML blocks from artifact text."""
        return scrub_text(text)
