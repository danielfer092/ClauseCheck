"""No-op TelemetryPort adapter for Mode 0, unit tests, and offline CLI runs."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager

from domain.ports.telemetry import (
    AttributePrimitive,
    PipelineStage,
    SecurityAuditEvent,
    SecurityEventType,
    TelemetrySpanHandle,
    TelemetrySurface,
)
from infrastructure.observability.metrics import SecurityMetricsRegistry


class NoOpSpanHandle:
    """No-op span handle satisfying TelemetrySpanHandle without SDK overhead."""

    def set_attribute(self, key: str, value: AttributePrimitive) -> None:
        """Ignore span attribute safely."""
        _ = (key, value)

    def record_exception(self, exc: BaseException) -> None:
        """Ignore exception recording safely."""
        _ = exc


class NoOpTelemetryAdapter:
    """Zero-network TelemetryPort implementation with optional SecurityMetricsRegistry sync."""

    def __init__(self, *, metrics: SecurityMetricsRegistry | None = None) -> None:
        self._metrics = metrics

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> Iterator[TelemetrySpanHandle]:
        """Yield a no-op span handle without creating network sockets."""
        _ = (name, attributes)
        yield NoOpSpanHandle()

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        """Optionally mirror audit request counts to SecurityMetricsRegistry."""
        _ = (surface, duration_seconds, grounding_status)
        if self._metrics is not None:
            self._metrics.increment("audit_requests_total")
            if short_circuited:
                self._metrics.increment("audit_short_circuited_total")

    def record_stage_duration(
        self,
        *,
        stage: PipelineStage,
        duration_seconds: float,
    ) -> None:
        """No-op stage duration recording."""
        _ = (stage, duration_seconds)

    def record_http_error(self, *, status_code: int, error_code: str) -> None:
        """No-op HTTP error recording."""
        _ = (status_code, error_code)

    def record_security_event(self, *, event_type: SecurityEventType, amount: int = 1) -> None:
        """Mirror security event counts into SecurityMetricsRegistry when configured."""
        if self._metrics is not None:
            self._metrics.record_event_type(event_type, amount=amount)

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        """No-op external security audit emission (Mode 0 emitter handles local audit logs)."""
        _ = event

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """No-op LLM token usage recording."""
        _ = (provider, model, input_tokens, output_tokens)

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """No-op exception alerting."""
        _ = (exc, context)

    def get_llm_callbacks(self) -> Sequence[object]:
        """Return empty callbacks sequence."""
        return ()

    def flush(self) -> None:
        """No-op flush."""

    def shutdown(self) -> None:
        """No-op shutdown."""
