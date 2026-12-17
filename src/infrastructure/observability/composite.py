"""CompositeTelemetryAdapter and 3-mode .env-driven factory (ADR-0006)."""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Literal, TextIO

from domain.ports.telemetry import (
    AttributePrimitive,
    PipelineStage,
    ScrubberChannel,
    SecurityAuditEvent,
    SecurityEventType,
    TelemetrySpanHandle,
    TelemetrySurface,
)
from infrastructure.config import ObservabilitySettings
from infrastructure.observability.llm_tracing import build_llm_callbacks
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.noop import NoOpSpanHandle, NoOpTelemetryAdapter
from infrastructure.observability.otel import OTelTelemetryAdapter
from infrastructure.observability.scrubber import scrub_text
from infrastructure.observability.security_audit import SecurityAuditEmitter
from infrastructure.observability.sentry import SentryTelemetryAdapter
from infrastructure.observability.siem import SiemHttpShipper

_logger = logging.getLogger(__name__)


class CompositeTelemetryAdapter:
    """Single TelemetryPort facade composing OTel/NoOp, SecurityAuditEmitter, Sentry, and LLM."""

    def __init__(
        self,
        *,
        external_adapter: NoOpTelemetryAdapter | OTelTelemetryAdapter,
        audit_emitter: SecurityAuditEmitter,
        sentry_adapter: SentryTelemetryAdapter | None = None,
        llm_callbacks: Sequence[object] = (),
        metrics: SecurityMetricsRegistry | None = None,
    ) -> None:
        self._external = external_adapter
        self._audit_emitter = audit_emitter
        self._sentry = sentry_adapter
        self._llm_callbacks = tuple(llm_callbacks)
        self._metrics = metrics

    @property
    def external_adapter(self) -> NoOpTelemetryAdapter | OTelTelemetryAdapter:
        """Expose underlying OTel or NoOp adapter for inspection and /metrics rendering."""
        return self._external

    @property
    def sentry_adapter(self) -> SentryTelemetryAdapter | None:
        """Expose active Sentry adapter or None when disabled/failed open."""
        return self._sentry

    def render_prometheus_metrics(self) -> str:
        """Render Prometheus exposition text when OTel Prometheus registry is enabled."""
        if isinstance(self._external, OTelTelemetryAdapter):
            return self._external.render_prometheus_metrics()
        return ""

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> Iterator[TelemetrySpanHandle]:
        """Start span via active OTel/NoOp adapter, degrading fail-open on setup/exit errors."""
        cm: AbstractContextManager[TelemetrySpanHandle] | None = None
        handle: TelemetrySpanHandle
        try:
            cm = self._external.start_span(name, attributes=attributes)
            handle = cm.__enter__()
        except Exception:
            cm = None
            handle = NoOpSpanHandle()

        try:
            yield handle
        except BaseException as exc:
            if cm is not None:
                try:
                    cm.__exit__(type(exc), exc, exc.__traceback__)
                except Exception:
                    pass
            raise
        else:
            if cm is not None:
                try:
                    cm.__exit__(None, None, None)
                except Exception:
                    pass

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        """Record overall audit request duration and counter fail-open."""
        try:
            self._external.record_audit_request(
                surface=surface,
                duration_seconds=duration_seconds,
                short_circuited=short_circuited,
                grounding_status=grounding_status,
            )
        except Exception:
            pass

    def record_stage_duration(
        self,
        *,
        stage: PipelineStage,
        duration_seconds: float,
    ) -> None:
        """Record bounded pipeline stage duration fail-open."""
        try:
            self._external.record_stage_duration(stage=stage, duration_seconds=duration_seconds)
        except Exception:
            pass

    def record_http_error(self, *, status_code: int, error_code: str) -> None:
        """Record HTTP error counter fail-open."""
        try:
            self._external.record_http_error(status_code=status_code, error_code=error_code)
        except Exception:
            pass

    def record_security_event(self, *, event_type: SecurityEventType, amount: int = 1) -> None:
        """Record bounded security event counter fail-open."""
        try:
            self._external.record_security_event(event_type=event_type, amount=amount)
        except Exception:
            pass

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        """Emit unsampled security audit event enriched with active OTel trace_id if present."""
        enriched = event
        if event.trace_id is None and isinstance(self._external, OTelTelemetryAdapter):
            active_trace = self._external.current_trace_id()
            if active_trace is not None:
                enriched = event.model_copy(update={"trace_id": active_trace})
        try:
            self._audit_emitter.emit(enriched)
        except Exception:
            pass

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """Record LLM token usage fail-open."""
        try:
            self._external.record_llm_usage(
                provider=provider,
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
            )
        except Exception:
            pass

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """Forward exception to active span and Sentry adapter fail-open."""
        try:
            self._external.capture_exception(exc, context=context)
        except Exception:
            pass
        if self._sentry is not None:
            try:
                self._sentry.capture_exception(exc, context=context)
            except Exception:
                pass

    def get_llm_callbacks(self) -> Sequence[object]:
        """Return scrubbed LLM tracing callbacks."""
        return self._llm_callbacks

    def flush(self) -> None:
        """Flush all active telemetry sinks fail-open."""
        try:
            self._external.flush()
        except Exception:
            pass
        if self._sentry is not None:
            try:
                self._sentry.flush()
            except Exception:
                pass
        try:
            self._audit_emitter.flush()
        except Exception:
            pass

    def shutdown(self) -> None:
        """Shutdown all active telemetry sinks and audit file handles fail-open."""
        try:
            self._external.shutdown()
        except Exception:
            pass
        if self._sentry is not None:
            try:
                self._sentry.shutdown()
            except Exception:
                pass
        try:
            self._audit_emitter.close()
        except Exception:
            pass


def build_telemetry_adapter(
    settings: ObservabilitySettings,
    *,
    environment: Literal["production", "development"] = "production",
    metrics: SecurityMetricsRegistry | None = None,
    audit_stream: TextIO | None = None,
    workspace_root: Path | None = None,
) -> CompositeTelemetryAdapter:
    """Validate ObservabilitySettings and compose the 3-mode ADR-0006 TelemetryPort adapter."""
    settings.validate_for_environment(environment)
    active_metrics = metrics or SecurityMetricsRegistry()

    use_otel = bool(settings.otel_exporter_otlp_endpoint or settings.observability_metrics_enabled)
    external_adapter: NoOpTelemetryAdapter | OTelTelemetryAdapter
    if use_otel:
        external_adapter = OTelTelemetryAdapter(
            service_name=settings.otel_service_name,
            otlp_endpoint=settings.otel_exporter_otlp_endpoint,
            export_timeout_seconds=settings.otel_export_timeout_seconds,
            metrics=active_metrics,
            enable_prometheus=settings.observability_metrics_enabled,
        )
    else:
        external_adapter = NoOpTelemetryAdapter(metrics=active_metrics)

    def _on_drop(channel: ScrubberChannel) -> None:
        if isinstance(external_adapter, OTelTelemetryAdapter):
            external_adapter.increment_scrubber_dropped(channel=channel, record_registry=False)

    siem_shipper: SiemHttpShipper | None = None
    if settings.siem_webhook_url:
        siem_shipper = SiemHttpShipper(
            webhook_url=settings.siem_webhook_url,
            api_key=settings.siem_api_key,
            timeout_seconds=settings.siem_timeout_seconds,
            max_retries=settings.siem_max_retries,
            backoff_base_seconds=settings.siem_backoff_base_seconds,
            queue_maxsize=settings.siem_queue_maxsize,
            metrics=active_metrics,
        )

    audit_emitter = SecurityAuditEmitter(
        stream_name=settings.security_audit_stream,
        stream=audit_stream,
        log_file_path=settings.security_audit_log_file,
        workspace_root=workspace_root,
        metrics=active_metrics,
        on_scrubber_drop=_on_drop,
        siem_shipper=siem_shipper,
    )

    sentry_adapter: SentryTelemetryAdapter | None = None
    if settings.sentry_dsn is not None and settings.sentry_dsn.get_secret_value().strip():
        try:
            candidate_sentry = SentryTelemetryAdapter(
                dsn=settings.sentry_dsn,
                traces_sample_rate=settings.sentry_traces_sample_rate,
                environment=environment,
                metrics=active_metrics,
                on_scrubber_drop=_on_drop,
            )
            if candidate_sentry.enabled:
                sentry_adapter = candidate_sentry
        except Exception as exc:
            _logger.warning(
                "Sentry adapter initialization failed (%s: %s); continuing without Sentry.",
                type(exc).__name__,
                scrub_text(str(exc)),
            )
            sentry_adapter = None

    llm_callbacks = build_llm_callbacks(
        settings,
        metrics=active_metrics,
        on_scrubber_drop=_on_drop,
    )

    return CompositeTelemetryAdapter(
        external_adapter=external_adapter,
        audit_emitter=audit_emitter,
        sentry_adapter=sentry_adapter,
        llm_callbacks=llm_callbacks,
        metrics=active_metrics,
    )
