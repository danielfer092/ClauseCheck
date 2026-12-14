"""OpenTelemetry traces, low-cardinality metrics, ScrubbingSpanProcessor, and Prometheus output."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace as otel_trace
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader, PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
)
from opentelemetry.trace import Link, Status, StatusCode
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

from domain.ports.telemetry import (
    AttributePrimitive,
    PipelineStage,
    ScrubberChannel,
    SecurityAuditEvent,
    SecurityEventType,
    TelemetrySpanHandle,
    TelemetrySurface,
)
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.scrubber import safe_scrub, scrub_mapping, scrub_text, scrub_value


def _to_otel_primitive(value: Any) -> AttributePrimitive:
    if isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, default=str, ensure_ascii=False)
    return str(value)


class ScrubbingSpanProcessor(SpanProcessor):
    """Defense-in-depth SpanProcessor enforcing fail-closed scrubbing before export."""

    def __init__(
        self,
        next_processor: SpanProcessor | None = None,
        *,
        on_drop: Any = None,
    ) -> None:
        self._next = next_processor
        self._on_drop = on_drop

    def _notify_drop(self) -> None:
        if self._on_drop is not None:
            try:
                self._on_drop("otel")
            except Exception:
                pass

    def on_start(
        self,
        span: Span,
        parent_context: otel_context.Context | None = None,
    ) -> None:
        if self._next is not None:
            self._next.on_start(span, parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        try:
            raw_attrs = dict(span.attributes or {})
            if raw_attrs == {"telemetry.scrubber_dropped": True}:
                scrubbed_attrs: dict[str, AttributePrimitive] = {"telemetry.scrubber_dropped": True}
            else:
                ok_attrs, scrubbed_map = safe_scrub(
                    scrub_mapping,
                    raw_attrs,
                    channel="otel",
                    on_drop=self._on_drop,
                )
                if not ok_attrs or not isinstance(scrubbed_map, dict):
                    return
                scrubbed_attrs = {str(k): _to_otel_primitive(v) for k, v in scrubbed_map.items()}

            ok_name, scrubbed_name = safe_scrub(
                scrub_text,
                span.name,
                channel="otel",
                on_drop=self._on_drop,
            )
            if not ok_name or not isinstance(scrubbed_name, str):
                return

            scrubbed_events: list[Event] = []
            for ev in span.events:
                ok_ev_name, ev_name = safe_scrub(
                    scrub_text,
                    ev.name,
                    channel="otel",
                    on_drop=self._on_drop,
                )
                if not ok_ev_name or not isinstance(ev_name, str):
                    return
                ok_ev_attrs, scrubbed_ev_map = safe_scrub(
                    scrub_mapping,
                    dict(ev.attributes or {}),
                    channel="otel",
                    on_drop=self._on_drop,
                )
                if not ok_ev_attrs or not isinstance(scrubbed_ev_map, dict):
                    return
                ev_attrs: dict[str, AttributePrimitive] = {
                    str(k): _to_otel_primitive(v) for k, v in scrubbed_ev_map.items()
                }
                scrubbed_events.append(
                    Event(name=ev_name, attributes=ev_attrs, timestamp=ev.timestamp)
                )

            raw_status = span.status
            if raw_status.description:
                ok_desc, scrubbed_desc = safe_scrub(
                    scrub_text,
                    raw_status.description,
                    channel="otel",
                    on_drop=self._on_drop,
                )
                if not ok_desc or not isinstance(scrubbed_desc, str):
                    return
                scrubbed_status = Status(
                    status_code=raw_status.status_code,
                    description=scrubbed_desc,
                )
            else:
                scrubbed_status = raw_status

            scrubbed_links: list[Link] = []
            for link in span.links:
                if link.attributes:
                    ok_link, scrubbed_link_map = safe_scrub(
                        scrub_mapping,
                        dict(link.attributes),
                        channel="otel",
                        on_drop=self._on_drop,
                    )
                    if not ok_link or not isinstance(scrubbed_link_map, dict):
                        return
                    link_attrs: dict[str, AttributePrimitive] = {
                        str(k): _to_otel_primitive(v) for k, v in scrubbed_link_map.items()
                    }
                    scrubbed_links.append(Link(context=link.context, attributes=link_attrs))
                else:
                    scrubbed_links.append(link)

            scrubbed_span = ReadableSpan(
                name=scrubbed_name,
                context=span.context,
                parent=span.parent,
                resource=span.resource,
                attributes=scrubbed_attrs,
                events=tuple(scrubbed_events),
                links=tuple(scrubbed_links),
                kind=span.kind,
                status=scrubbed_status,
                start_time=span.start_time,
                end_time=span.end_time,
                instrumentation_scope=span.instrumentation_scope,
            )
        except Exception:
            self._notify_drop()
            return

        if self._next is not None:
            try:
                self._next.on_end(scrubbed_span)
            except Exception:
                # Fail-open for availability if downstream exporter fails.
                pass

    def shutdown(self) -> None:
        if self._next is not None:
            try:
                self._next.shutdown()
            except Exception:
                pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        if self._next is not None:
            try:
                return bool(self._next.force_flush(timeout_millis))
            except Exception:
                return False
        return True


class _OTelSpanHandle:
    """Span handle scrubbing attributes before setting them on an active OTel Span."""

    def __init__(self, span: otel_trace.Span, *, on_drop: Any) -> None:
        self._span = span
        self._on_drop = on_drop

    def set_attribute(self, key: str, value: AttributePrimitive) -> None:
        ok, scrubbed = safe_scrub(
            lambda v: scrub_value(v, key_hint=key),
            value,
            channel="otel",
            on_drop=self._on_drop,
        )
        if not ok:
            self._span.set_attribute("telemetry.scrubber_dropped", True)
            return
        self._span.set_attribute(key, _to_otel_primitive(scrubbed))

    def record_exception(self, exc: BaseException, *, set_error_status: bool = False) -> None:
        ok, scrubbed_msg = safe_scrub(
            scrub_text,
            str(exc),
            channel="otel",
            on_drop=self._on_drop,
        )
        safe_type = type(exc).__name__
        self._span.set_attribute("exception.type", safe_type)
        if ok and isinstance(scrubbed_msg, str):
            truncated = scrubbed_msg[:512]
            self._span.set_attribute("exception.message", truncated)
            desc = f"{safe_type}: {truncated[:256]}" if truncated else safe_type
        else:
            self._span.set_attribute("telemetry.scrubber_dropped", True)
            desc = safe_type
        if set_error_status:
            self._span.set_status(Status(StatusCode.ERROR, description=desc))


class OTelTelemetryAdapter:
    """Isolated OpenTelemetry TracerProvider + MeterProvider + Prometheus exposition adapter."""

    def __init__(
        self,
        *,
        service_name: str = "clausecheck",
        otlp_endpoint: str | None = None,
        export_timeout_seconds: float = 2.0,
        span_exporter: SpanExporter | None = None,
        metric_reader: MetricReader | None = None,
        metrics: SecurityMetricsRegistry | None = None,
        enable_prometheus: bool = False,
    ) -> None:
        self._metrics = metrics
        self._enable_prometheus = enable_prometheus
        self._timeout_ms = max(100, int(export_timeout_seconds * 1000))
        resource = Resource.create({"service.name": service_name})

        # Isolated TracerProvider
        self._tracer_provider = TracerProvider(resource=resource)
        downstream_processor: SpanProcessor | None = None
        if span_exporter is not None:
            downstream_processor = SimpleSpanProcessor(span_exporter)
        elif otlp_endpoint:
            endpoint_base = otlp_endpoint.rstrip("/")
            otlp_span_exporter = OTLPSpanExporter(
                endpoint=f"{endpoint_base}/v1/traces",
                timeout=export_timeout_seconds,
            )
            downstream_processor = BatchSpanProcessor(
                otlp_span_exporter,
                max_queue_size=512,
                max_export_batch_size=128,
                export_timeout_millis=self._timeout_ms,
            )

        self._span_processor = ScrubbingSpanProcessor(
            downstream_processor,
            on_drop=self._on_scrubber_drop,
        )
        self._tracer_provider.add_span_processor(self._span_processor)
        self._tracer = self._tracer_provider.get_tracer("clausecheck.observability")

        # Isolated MeterProvider
        readers: list[MetricReader] = []
        if metric_reader is not None:
            readers.append(metric_reader)
        elif otlp_endpoint:
            endpoint_base = otlp_endpoint.rstrip("/")
            otlp_metric_exporter = OTLPMetricExporter(
                endpoint=f"{endpoint_base}/v1/metrics",
                timeout=export_timeout_seconds,
            )
            readers.append(
                PeriodicExportingMetricReader(
                    otlp_metric_exporter,
                    export_interval_millis=5000,
                    export_timeout_millis=self._timeout_ms,
                )
            )

        self._meter_provider = MeterProvider(resource=resource, metric_readers=readers)
        meter = self._meter_provider.get_meter("clausecheck.observability")

        self._otel_audit_duration = meter.create_histogram(
            "clausecheck_audit_duration_seconds",
            unit="s",
        )
        self._otel_stage_duration = meter.create_histogram(
            "clausecheck_stage_duration_seconds",
            unit="s",
        )
        self._otel_audit_requests = meter.create_counter("clausecheck_audit_requests_total")
        self._otel_http_errors = meter.create_counter("clausecheck_http_errors_total")
        self._otel_security_events = meter.create_counter("clausecheck_security_events_total")
        self._otel_scrubber_dropped = meter.create_counter(
            "clausecheck_telemetry_scrubber_dropped_total"
        )
        self._otel_llm_tokens = meter.create_counter("clausecheck_llm_tokens_total")

        # Isolated Prometheus registry (low-cardinality labels only)
        self._prom_registry: CollectorRegistry | None = None
        if enable_prometheus:
            reg = CollectorRegistry(auto_describe=True)
            self._prom_registry = reg
            self._prom_audit_duration = Histogram(
                "clausecheck_audit_duration_seconds",
                "Compliance audit duration in seconds",
                ["surface", "short_circuited", "grounding_status"],
                registry=reg,
            )
            self._prom_stage_duration = Histogram(
                "clausecheck_stage_duration_seconds",
                "Audit stage duration in seconds",
                ["stage"],
                registry=reg,
            )
            self._prom_audit_requests = Counter(
                "clausecheck_audit_requests_total",
                "Total compliance audit requests",
                ["surface", "grounding_status", "short_circuited"],
                registry=reg,
            )
            self._prom_http_errors = Counter(
                "clausecheck_http_errors_total",
                "Total HTTP 4xx/5xx error responses",
                ["status_class", "error_code"],
                registry=reg,
            )
            self._prom_security_events = Counter(
                "clausecheck_security_events_total",
                "Total bounded security events",
                ["event_type"],
                registry=reg,
            )
            self._prom_scrubber_dropped = Counter(
                "clausecheck_telemetry_scrubber_dropped_total",
                "Total telemetry payloads dropped fail-closed by privacy scrubber",
                ["channel"],
                registry=reg,
            )
            self._prom_llm_tokens = Counter(
                "clausecheck_llm_tokens_total",
                "Total LLM tokens consumed",
                ["provider", "model", "token_type"],
                registry=reg,
            )

    def _on_scrubber_drop(self, channel: ScrubberChannel) -> None:
        self.increment_scrubber_dropped(channel=channel)

    def increment_scrubber_dropped(
        self,
        *,
        channel: ScrubberChannel,
        record_registry: bool = True,
    ) -> None:
        """Record a fail-closed scrubber drop in OTel, Prometheus, and optional registry."""
        if record_registry and self._metrics is not None:
            self._metrics.increment("telemetry_scrubber_dropped_total")
        try:
            self._otel_scrubber_dropped.add(1, {"channel": channel})
            if self._prom_registry is not None:
                self._prom_scrubber_dropped.labels(channel=channel).inc(1)
        except Exception:
            pass

    def current_trace_id(self) -> str | None:
        """Return active 32-hex OTel trace ID when inside an active span."""
        try:
            ctx = otel_trace.get_current_span().get_span_context()
            if ctx is not None and ctx.is_valid:
                return format(ctx.trace_id, "032x")
        except Exception:
            return None
        return None

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> Iterator[TelemetrySpanHandle]:
        """Start an isolated OTel span with scrubbed primitive attributes."""
        safe_attrs: dict[str, AttributePrimitive] = {}
        if attributes:
            ok, scrubbed = safe_scrub(
                scrub_mapping,
                dict(attributes),
                channel="otel",
                on_drop=self._on_scrubber_drop,
            )
            if ok and isinstance(scrubbed, dict):
                safe_attrs = {str(k): _to_otel_primitive(v) for k, v in scrubbed.items()}
            else:
                safe_attrs = {"telemetry.scrubber_dropped": True}

        with self._tracer.start_as_current_span(
            name,
            attributes=safe_attrs,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            handle = _OTelSpanHandle(span, on_drop=self._on_scrubber_drop)
            try:
                yield handle
            except BaseException as exc:
                handle.record_exception(exc, set_error_status=True)
                raise

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        """Record low-cardinality request duration and counter."""
        if self._metrics is not None:
            self._metrics.increment("audit_requests_total")
            if short_circuited:
                self._metrics.increment("audit_short_circuited_total")
        short_str = "true" if short_circuited else "false"
        attrs = {
            "surface": surface,
            "short_circuited": short_str,
            "grounding_status": grounding_status,
        }
        try:
            self._otel_audit_duration.record(max(0.0, duration_seconds), attrs)
            self._otel_audit_requests.add(1, attrs)
            if self._prom_registry is not None:
                self._prom_audit_duration.labels(**attrs).observe(max(0.0, duration_seconds))
                self._prom_audit_requests.labels(**attrs).inc(1)
        except Exception:
            pass

    def record_stage_duration(
        self,
        *,
        stage: PipelineStage,
        duration_seconds: float,
    ) -> None:
        """Record bounded pipeline stage duration."""
        attrs = {"stage": stage}
        try:
            self._otel_stage_duration.record(max(0.0, duration_seconds), attrs)
            if self._prom_registry is not None:
                self._prom_stage_duration.labels(**attrs).observe(max(0.0, duration_seconds))
        except Exception:
            pass

    def record_http_error(self, *, status_code: int, error_code: str) -> None:
        """Record bounded HTTP error counter (status_class + error_code)."""
        status_class = "5xx" if status_code >= 500 else "4xx"
        safe_code = error_code.strip().upper()[:48] or "UNKNOWN"
        attrs = {"status_class": status_class, "error_code": safe_code}
        try:
            self._otel_http_errors.add(1, attrs)
            if self._prom_registry is not None:
                self._prom_http_errors.labels(**attrs).inc(1)
        except Exception:
            pass

    def record_security_event(self, *, event_type: SecurityEventType, amount: int = 1) -> None:
        """Record bounded security event counter in OTel, Prometheus, and registry."""
        if amount < 0:
            return
        if self._metrics is not None:
            self._metrics.record_event_type(event_type, amount=amount)
        attrs = {"event_type": event_type}
        try:
            self._otel_security_events.add(amount, attrs)
            if self._prom_registry is not None:
                self._prom_security_events.labels(**attrs).inc(amount)
        except Exception:
            pass

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        """No-op on OTel adapter (SecurityAuditEmitter handles unsampled audit records)."""
        _ = event

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """Record bounded LLM token usage counters."""
        safe_provider = (provider.strip().lower() or "unknown")[:32]
        safe_model = (model.strip() or "unknown")[:64]
        try:
            if input_tokens > 0:
                in_attrs = {"provider": safe_provider, "model": safe_model, "token_type": "input"}
                self._otel_llm_tokens.add(input_tokens, in_attrs)
                if self._prom_registry is not None:
                    self._prom_llm_tokens.labels(**in_attrs).inc(input_tokens)
            if output_tokens > 0:
                out_attrs = {"provider": safe_provider, "model": safe_model, "token_type": "output"}
                self._otel_llm_tokens.add(output_tokens, out_attrs)
                if self._prom_registry is not None:
                    self._prom_llm_tokens.labels(**out_attrs).inc(output_tokens)
        except Exception:
            pass

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """Record scrubbed exception on active OTel span if one is open."""
        _ = context
        try:
            span = otel_trace.get_current_span()
            if span is not None and span.is_recording():
                _OTelSpanHandle(span, on_drop=self._on_scrubber_drop).record_exception(exc)
        except Exception:
            pass

    def get_llm_callbacks(self) -> Sequence[object]:
        """Return empty callbacks sequence (LLM tracing lives in llm_tracing.py)."""
        return ()

    def render_prometheus_metrics(self) -> str:
        """Render Prometheus text exposition payload from isolated CollectorRegistry."""
        if self._prom_registry is None:
            return ""
        return generate_latest(self._prom_registry).decode("utf-8")

    def flush(self) -> None:
        """Flush traces and metrics best-effort within bounded timeout."""
        try:
            self._tracer_provider.force_flush(timeout_millis=min(self._timeout_ms, 1000))
        except Exception:
            pass
        try:
            self._meter_provider.force_flush(timeout_millis=min(self._timeout_ms, 1000))
        except Exception:
            pass

    def shutdown(self) -> None:
        """Shutdown isolated OTel providers cleanly without throwing."""
        try:
            self._tracer_provider.shutdown()
        except Exception:
            pass
        try:
            self._meter_provider.shutdown()
        except Exception:
            pass
