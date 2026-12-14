"""Pure domain telemetry port, span handle protocol, and security audit DTOs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

TelemetrySurface = Literal["api", "cli", "mcp", "db", "config"]
AuditEventSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
AuditEventOutcome = Literal["SUCCESS", "DENIED", "BLOCKED", "FAILED"]
PipelineStage = Literal[
    "prefilter",
    "rag_retrieve",
    "xref_resolve",
    "llm_audit",
    "citation_verify",
]
SecurityEventType = Literal[
    "auth_401",
    "auth_store_503",
    "tenant_403",
    "allowlist_422",
    "rate_limit_429",
    "ssrf_blocked",
    "ast_dos",
    "prompt_injection",
    "citation_quarantined",
    "admin_change",
]
ScrubberChannel = Literal["otel", "sentry", "siem", "llm", "log"]
TokenType = Literal["input", "output"]
AttributePrimitive = str | int | float | bool


class SecurityAuditEvent(BaseModel):
    """Pure unsampled security and administrative audit record schema (ADR-0006)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: str = Field(min_length=3, max_length=128)
    severity: AuditEventSeverity
    surface: TelemetrySurface
    actor_hash: str = Field(default="system", min_length=1, max_length=128)
    tenant_hash: str = Field(default="global", min_length=1, max_length=128)
    source_ip_hash: str = Field(default="local", min_length=1, max_length=128)
    target_resource: str = Field(min_length=1, max_length=256)
    outcome: AuditEventOutcome
    trace_id: str | None = Field(default=None, max_length=64)
    metadata: dict[str, AttributePrimitive] = Field(default_factory=dict)

    @field_validator("timestamp_utc")
    @classmethod
    def _ensure_utc_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("event_type", "target_resource")
    @classmethod
    def _strip_and_require_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("SecurityAuditEvent string identifiers must not be blank.")
        return cleaned


@runtime_checkable
class TelemetrySpanHandle(Protocol):
    """Minimal span handle exposed across hexagonal boundaries without SDK types."""

    def set_attribute(self, key: str, value: AttributePrimitive) -> None:
        """Attach a scrubbed primitive attribute to the active span."""
        ...

    def record_exception(self, exc: BaseException) -> None:
        """Record sanitized exception metadata on the active span."""
        ...


@runtime_checkable
class TelemetryPort(Protocol):
    """Pure domain port abstracting traces, low-cardinality metrics, audit logs, and APM."""

    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> AbstractContextManager[TelemetrySpanHandle]:
        """Start an isolated tracing span context for an audit request or pipeline stage."""
        ...

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        """Record overall audit latency and outcome counter."""
        ...

    def record_stage_duration(
        self,
        *,
        stage: PipelineStage,
        duration_seconds: float,
    ) -> None:
        """Record latency for one compliance audit pipeline stage."""
        ...

    def record_http_error(
        self,
        *,
        status_code: int,
        error_code: str,
    ) -> None:
        """Record an HTTP 4xx/5xx error metric using bounded status_class and error_code."""
        ...

    def record_security_event(
        self,
        *,
        event_type: SecurityEventType,
        amount: int = 1,
    ) -> None:
        """Increment bounded security counter and mirror to SecurityMetricsRegistry."""
        ...

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        """Emit an unsampled, scrubbed security or administrative audit JSON record."""
        ...

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """Record bounded LLM token usage counters."""
        ...

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """Forward a scrubbed operational/upstream exception to error alerting."""
        ...

    def get_llm_callbacks(self) -> Sequence[object]:
        """Return scrubbed LLM callback objects (empty sequence when LLM tracing is disabled)."""
        ...

    def flush(self) -> None:
        """Flush buffered telemetry best-effort without blocking caller completion."""
        ...

    def shutdown(self) -> None:
        """Flush and release underlying exporter threads/clients cleanly."""
        ...
