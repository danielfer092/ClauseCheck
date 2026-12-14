"""Unit tests for OTelTelemetryAdapter, SentryTelemetryAdapter, LLM tracing, and Composite."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
import sentry_sdk
from langchain_core.messages import HumanMessage
from langchain_core.outputs import ChatGeneration, LLMResult
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanContext, Status, StatusCode, TraceFlags
from pydantic import SecretStr

from domain.entities.normative_chunk import HierarchyLevel, NormativeChunk, SourceType
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.config import ObservabilitySettings
from infrastructure.observability.composite import (
    CompositeTelemetryAdapter,
    build_telemetry_adapter,
)
from infrastructure.observability.llm_tracing import (
    ScrubbingLLMCallbackHandler,
    build_llm_callbacks,
    langsmith_hide_payload,
)
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.noop import NoOpTelemetryAdapter
from infrastructure.observability.otel import OTelTelemetryAdapter, ScrubbingSpanProcessor
from infrastructure.observability.security_audit import SecurityAuditEmitter
from infrastructure.observability.sentry import SentryTelemetryAdapter


def test_otel_scrubbing_span_processor_strips_secrets_and_drops_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ScrubbingSpanProcessor scrubs attributes and fails closed on scrubber errors."""
    span_exporter = InMemorySpanExporter()
    metric_reader = InMemoryMetricReader()
    metrics = SecurityMetricsRegistry()
    adapter = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        span_exporter=span_exporter,
        metric_reader=metric_reader,
        metrics=metrics,
        enable_prometheus=True,
    )

    fake_secret = "AIza" + ("0" * 16)
    with adapter.start_span(
        "clausecheck.audit.request",
        attributes={
            "surface": "api",
            "leaked_hint": f"GOOGLE_API_KEY={fake_secret}",
            "untrusted_context": "<untrusted_context_1111>raw repo</untrusted_context_1111>",
            "normative_content": "CONFIDENTIAL INTERNAL POLICY",
        },
    ) as span:
        span.set_attribute("tenant_hash", "abc123")
        span.set_attribute("extra_secret", f'{{"api_key": "{fake_secret}"}}')

    adapter.flush()
    finished = span_exporter.get_finished_spans()
    assert len(finished) == 1
    attrs = dict(finished[0].attributes or {})
    assert attrs["surface"] == "api"
    assert attrs["tenant_hash"] == "abc123"
    assert fake_secret not in str(attrs)
    assert "CONFIDENTIAL INTERNAL POLICY" not in str(attrs)
    assert "raw repo" not in str(attrs)

    def _boom(_value: object) -> object:
        raise RuntimeError("scrubber crash")

    monkeypatch.setattr("infrastructure.observability.otel.scrub_mapping", _boom)
    with adapter.start_span("clausecheck.llm.audit", attributes={"secret": fake_secret}):
        pass
    adapter.flush()
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] == 1
    last_attrs = dict(span_exporter.get_finished_spans()[-1].attributes or {})
    assert last_attrs.get("telemetry.scrubber_dropped") is True
    assert fake_secret not in str(last_attrs)
    adapter.shutdown()


def test_otel_metrics_enforce_low_cardinality_and_prometheus_exposition() -> None:
    """All 7 OTel/Prometheus metrics enforce bounded labels without high-cardinality keys."""
    span_exporter = InMemorySpanExporter()
    metric_reader = InMemoryMetricReader()
    metrics = SecurityMetricsRegistry()
    adapter = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        span_exporter=span_exporter,
        metric_reader=metric_reader,
        metrics=metrics,
        enable_prometheus=True,
    )

    adapter.record_audit_request(
        surface="api",
        duration_seconds=0.25,
        short_circuited=False,
        grounding_status="VERIFIED",
    )
    adapter.record_stage_duration(stage="prefilter", duration_seconds=0.05)
    adapter.record_http_error(status_code=403, error_code="TENANT_MISMATCH")
    adapter.record_security_event(event_type="tenant_403")
    adapter.record_llm_usage(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        input_tokens=120,
        output_tokens=45,
    )
    adapter.increment_scrubber_dropped(channel="otel")
    adapter.flush()

    prom_text = adapter.render_prometheus_metrics()
    assert "clausecheck_audit_duration_seconds" in prom_text
    assert "clausecheck_stage_duration_seconds" in prom_text
    assert "clausecheck_audit_requests_total" in prom_text
    assert "clausecheck_http_errors_total" in prom_text
    assert "clausecheck_security_events_total" in prom_text
    assert "clausecheck_telemetry_scrubber_dropped_total" in prom_text
    assert "clausecheck_llm_tokens_total" in prom_text
    assert "tenant_id" not in prom_text
    assert "client_ip" not in prom_text
    assert "request_uuid" not in prom_text

    # ScrubbingSpanProcessor exposes direct sanitization helper
    assert isinstance(ScrubbingSpanProcessor, type)
    adapter.shutdown()


def test_otel_start_span_and_processor_scrub_events_status_and_drop_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """start_span and ScrubbingSpanProcessor scrub span.events & status.description fail-closed."""
    span_exporter = InMemorySpanExporter()
    metrics = SecurityMetricsRegistry()
    adapter = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        span_exporter=span_exporter,
        metric_reader=InMemoryMetricReader(),
        metrics=metrics,
    )
    fake_secret = "AIza" + ("0" * 16)

    with pytest.raises(RuntimeError):
        with adapter.start_span("clausecheck.llm.audit", attributes={"surface": "api"}):
            raise RuntimeError(f"boom GOOGLE_API_KEY={fake_secret}")

    adapter.flush()
    finished = span_exporter.get_finished_spans()
    assert len(finished) == 1
    span = finished[0]
    assert span.events == ()
    assert span.status.status_code == StatusCode.ERROR
    assert span.status.description is not None
    assert "RuntimeError" in span.status.description
    assert fake_secret not in span.status.description
    assert fake_secret not in str(dict(span.attributes or {}))
    assert dict(span.attributes or {}).get("exception.type") == "RuntimeError"

    # Direct ReadableSpan with raw exception events + status description
    downstream = InMemorySpanExporter()
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    dropped_calls: list[str] = []
    processor = ScrubbingSpanProcessor(
        SimpleSpanProcessor(downstream),
        on_drop=dropped_calls.append,
    )
    raw_span = ReadableSpan(
        name="clausecheck.raw",
        context=SpanContext(trace_id=1, span_id=2, is_remote=False, trace_flags=TraceFlags(1)),
        attributes={"api_key": fake_secret, "safe": "ok"},
        events=(
            Event(
                name="exception",
                attributes={
                    "exception.message": f"failed with GOOGLE_API_KEY={fake_secret}",
                    "exception.stacktrace": f"Traceback ... Authorization: Bearer tok_{'0' * 12}",
                },
                timestamp=1000,
            ),
        ),
        status=Status(StatusCode.ERROR, description=f"GOOGLE_API_KEY={fake_secret}"),
        start_time=100,
        end_time=200,
    )
    processor.on_end(raw_span)
    exported = downstream.get_finished_spans()
    assert len(exported) == 1
    exported_json = exported[0].to_json()
    assert fake_secret not in exported_json
    assert "tok_" + ("0" * 12) not in exported_json
    assert exported[0].attributes["safe"] == "ok"
    assert exported[0].attributes["api_key"] == "[REDACTED]"

    # Scrubber exception during on_end drops span completely (never calls downstream)
    def _boom_text(_value: object) -> str:
        raise RuntimeError("scrub_text exploded")

    monkeypatch.setattr("infrastructure.observability.otel.scrub_text", _boom_text)
    processor.on_end(raw_span)
    assert len(downstream.get_finished_spans()) == 1
    assert dropped_calls == ["otel"]
    adapter.shutdown()


def test_otel_exporter_fails_open_when_collector_port_is_closed() -> None:
    """Unreachable OTLP endpoint degrades gracefully without raising or blocking."""
    adapter = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        otlp_endpoint="http://127.0.0.1:59999",
        export_timeout_seconds=0.2,
    )
    with adapter.start_span("clausecheck.audit.request", attributes={"surface": "cli"}):
        adapter.record_audit_request(
            surface="cli",
            duration_seconds=0.01,
            short_circuited=True,
            grounding_status="SHORT_CIRCUITED",
        )
    adapter.flush()
    adapter.shutdown()


def test_sentry_adapter_hardens_flags_scrubs_events_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SentryTelemetryAdapter disables PII/locals, scrubs headers/bodies, and drops on error."""
    captured_envelopes: list[dict[str, object]] = []

    class _FakeTransport(sentry_sdk.transport.Transport):
        def __init__(self, options: dict[str, object] | None = None) -> None:
            self.options = options or {}

        def capture_envelope(self, envelope: object) -> None:
            for item in getattr(envelope, "items", []):
                payload = getattr(item, "payload", None)
                bytes_fn = getattr(payload, "get_bytes", None)
                if callable(bytes_fn):
                    import json

                    captured_envelopes.append(json.loads(bytes_fn().decode("utf-8")))

        def flush(self, timeout: float | None = None, callback: object = None) -> None:
            _ = (timeout, callback)

        def kill(self) -> None:
            pass

    metrics = SecurityMetricsRegistry()
    fake_dsn = "https://" + ("0" * 16) + "@o123.ingest.sentry.io/456"
    adapter = SentryTelemetryAdapter(
        dsn=SecretStr(fake_dsn),
        traces_sample_rate=0.0,
        metrics=metrics,
        transport=_FakeTransport(),
    )
    assert adapter.client_options["send_default_pii"] is False
    assert adapter.client_options["include_local_variables"] is False

    fake_key = "AIza" + ("0" * 16)
    adapter.capture_exception(
        RuntimeError(f"upstream failed with GOOGLE_API_KEY={fake_key}"),
        context={
            "request": {
                "headers": {
                    "X-API-Key": "key_" + ("0" * 12),
                    "Authorization": "Bearer tok_" + ("0" * 12),
                    "Cookie": "session=secret",
                },
                "data": "raw request body",
            },
            "code_excerpts": [("app.py", "def secret_fn(): pass")],
        },
    )
    adapter.flush()
    assert len(captured_envelopes) == 1
    serialized = str(captured_envelopes[0])
    assert fake_key not in serialized
    assert "key_" + ("0" * 12) not in serialized
    assert "tok_" + ("0" * 12) not in serialized
    assert "raw request body" not in serialized
    assert "def secret_fn" not in serialized

    def _boom(_value: object) -> object:
        raise RuntimeError("sentry scrubber crash")

    monkeypatch.setattr("infrastructure.observability.sentry.scrub_mapping", _boom)
    adapter.capture_exception(RuntimeError("should drop"))
    assert len(captured_envelopes) == 1
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] == 1
    adapter.shutdown()


def test_sentry_malformed_dsn_degrades_fail_open_without_secret_exposure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Malformed Sentry DSN degrades gracefully with Sentry disabled and no DSN leakage."""
    malformed_dsn = "https://example.com"
    adapter = SentryTelemetryAdapter(dsn=SecretStr(malformed_dsn))
    assert adapter.enabled is False
    adapter.capture_exception(RuntimeError("should be a safe no-op"))
    adapter.flush()
    adapter.shutdown()

    settings = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        sentry_dsn=SecretStr(malformed_dsn),
    )
    composite = build_telemetry_adapter(settings, environment="production")
    assert composite.sentry_adapter is None
    composite.capture_exception(RuntimeError("composite remains operational"))
    composite.shutdown()
    assert "Sentry" in caplog.text


def test_llm_tracing_opt_in_and_scrubbing_wrapper(monkeypatch: pytest.MonkeyPatch) -> None:
    """OBSERVABILITY_LLM_BACKEND='none' returns (); callbacks summarize & scrub fail-closed."""
    import json

    none_settings = ObservabilitySettings(_env_file=None)  # type: ignore[call-arg]
    assert build_llm_callbacks(none_settings) == ()

    forwarded_prompts: list[list[str]] = []
    forwarded_messages: list[list[list[object]]] = []
    forwarded_responses: list[object] = []
    forwarded_chain_inputs: list[dict[str, object]] = []
    forwarded_chain_outputs: list[dict[str, object]] = []

    class _FakeDownstreamCallback:
        def on_llm_start(
            self,
            serialized: dict[str, object],
            prompts: list[str],
            **kwargs: object,
        ) -> None:
            _ = (serialized, kwargs)
            forwarded_prompts.append(prompts)

        def on_chat_model_start(
            self,
            serialized: dict[str, object],
            messages: list[list[object]],
            **kwargs: object,
        ) -> None:
            _ = (serialized, kwargs)
            forwarded_messages.append(messages)

        def on_llm_end(self, response: object, **kwargs: object) -> None:
            _ = kwargs
            forwarded_responses.append(response)

        def on_chain_start(
            self,
            serialized: dict[str, object],
            inputs: dict[str, object],
            **kwargs: object,
        ) -> None:
            _ = (serialized, kwargs)
            forwarded_chain_inputs.append(inputs)

        def on_chain_end(self, outputs: dict[str, object], **kwargs: object) -> None:
            _ = kwargs
            forwarded_chain_outputs.append(outputs)

    metrics = SecurityMetricsRegistry()
    wrapper = ScrubbingLLMCallbackHandler(_FakeDownstreamCallback(), metrics=metrics)
    fake_secret = "AIza" + ("0" * 16)
    secret_policy = "CONFIDENTIAL INTERNAL POLICY TEXT"
    chunk = NormativeChunk(
        tenant_id="acme_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME",
        article_ref="POL-1",
        valid_from=date(2026, 1, 1),
        content=secret_policy,
    )

    wrapper.on_llm_start(
        {"name": "gemini", "api_key": fake_secret},
        [
            "<untrusted_context_1111>secret code</untrusted_context_1111> "
            f"GOOGLE_API_KEY={fake_secret} {secret_policy}"
        ],
        run_id=uuid4(),
    )
    assert len(forwarded_prompts) == 1
    prompt_summary = json.loads(forwarded_prompts[0][0])
    assert prompt_summary["redacted"] is True
    assert prompt_summary["prompt_count"] == 1
    assert prompt_summary["byte_length"] > 0
    assert len(prompt_summary["sha256_prefix"]) == 12
    assert fake_secret not in forwarded_prompts[0][0]
    assert "secret code" not in forwarded_prompts[0][0]
    assert secret_policy not in forwarded_prompts[0][0]

    wrapper.on_chat_model_start(
        {"name": "gemini"},
        [[HumanMessage(content=f"Policy: {secret_policy} GOOGLE_API_KEY={fake_secret}")]],
        run_id=uuid4(),
    )
    assert len(forwarded_messages) == 1
    msg_summary_raw = str(getattr(forwarded_messages[0][0][0], "content", ""))
    msg_summary = json.loads(msg_summary_raw)
    assert msg_summary["redacted"] is True
    assert msg_summary["message_count"] == 1
    assert msg_summary["byte_length"] > 0
    assert secret_policy not in msg_summary_raw
    assert fake_secret not in msg_summary_raw

    wrapper.on_llm_end(
        LLMResult(
            generations=[
                [ChatGeneration(text=secret_policy, message=HumanMessage(content=secret_policy))]
            ],
            llm_output={"token_usage": {"total_tokens": 10}, "api_key": fake_secret},
        ),
        run_id=uuid4(),
    )
    assert len(forwarded_responses) == 1
    res = forwarded_responses[0]
    assert isinstance(res, LLMResult)
    gen_text = res.generations[0][0].text
    assert secret_policy not in gen_text
    assert json.loads(gen_text)["generation_count"] == 1
    assert res.llm_output is not None
    assert res.llm_output["api_key"] == "[REDACTED]"

    wrapper.on_chain_start(
        {"name": "graph"},
        {"retrieved_chunks": [chunk], "raw_prompt": secret_policy},
        run_id=uuid4(),
    )
    wrapper.on_chain_end({"report": secret_policy}, run_id=uuid4())
    assert secret_policy not in str(forwarded_chain_inputs)
    assert secret_policy not in str(forwarded_chain_outputs)

    # LangSmith hide_inputs/hide_outputs always returns dict (even on non-mapping or crash)
    hidden_map = langsmith_hide_payload({"prompts": [secret_policy], "safe": "ok"})
    assert isinstance(hidden_map, dict)
    assert secret_policy not in str(hidden_map)
    assert hidden_map["safe"] == "ok"

    hidden_non_map = langsmith_hide_payload(f"raw string {secret_policy}")
    assert isinstance(hidden_non_map, dict)
    assert secret_policy not in str(hidden_non_map)
    assert hidden_non_map["redacted"] is True

    def _boom(_value: object) -> object:
        raise RuntimeError("llm scrubber error")

    monkeypatch.setattr("infrastructure.observability.llm_tracing.scrub_value", _boom)
    wrapper.on_llm_start({"name": "gemini"}, ["should drop"], run_id=uuid4())
    assert len(forwarded_prompts) == 1
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] == 1

    dropped_dict = langsmith_hide_payload({"k": "v"})
    assert dropped_dict == {"redacted": True, "dropped": True}


def test_build_telemetry_adapter_three_mode_routing_and_trace_correlation() -> None:
    """build_telemetry_adapter routes Mode 0/1/2 cleanly and propagates OTel trace_id to audit."""
    import io
    import json

    mode0 = ObservabilitySettings(_env_file=None)  # type: ignore[call-arg]
    metrics0 = SecurityMetricsRegistry()
    err0 = io.StringIO()
    adapter0 = build_telemetry_adapter(
        mode0,
        environment="production",
        metrics=metrics0,
        audit_stream=err0,
    )
    assert isinstance(adapter0, CompositeTelemetryAdapter)
    assert isinstance(adapter0.external_adapter, NoOpTelemetryAdapter)
    adapter0.emit_security_audit(
        SecurityAuditEvent(
            event_type="security.auth.failed",
            severity="HIGH",
            surface="api",
            target_resource="/api/v1/audit",
            outcome="DENIED",
        )
    )
    assert "security.auth.failed" in err0.getvalue()
    adapter0.shutdown()

    # Hybrid / Mode 1 OTel + SecurityAuditEmitter correlates trace_id
    span_exporter = InMemorySpanExporter()
    metric_reader = InMemoryMetricReader()
    metrics1 = SecurityMetricsRegistry()
    err1 = io.StringIO()
    otel = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        span_exporter=span_exporter,
        metric_reader=metric_reader,
        metrics=metrics1,
    )
    emitter1 = SecurityAuditEmitter(stream_name="stderr", stream=err1, metrics=metrics1)
    composite = CompositeTelemetryAdapter(
        external_adapter=otel,
        audit_emitter=emitter1,
        metrics=metrics1,
    )
    assert isinstance(composite, TelemetryPort)

    with composite.start_span("clausecheck.audit.request", attributes={"surface": "api"}):
        composite.emit_security_audit(
            SecurityAuditEvent(
                event_type="security.auth.tenant_mismatch",
                severity="HIGH",
                surface="api",
                target_resource="/api/v1/audit",
                outcome="DENIED",
            )
        )
    composite.flush()
    audit_record = json.loads(err1.getvalue().strip())
    assert audit_record["trace_id"] is not None
    assert len(audit_record["trace_id"]) == 32
    composite.shutdown()


def test_build_telemetry_adapter_avoids_double_counting_scrubber_drops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A single scrubber drop across OTel + audit emitter increments metrics exactly once."""
    import io

    settings = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_metrics_enabled=True,
    )
    metrics = SecurityMetricsRegistry()
    adapter = build_telemetry_adapter(
        settings,
        environment="development",
        metrics=metrics,
        audit_stream=io.StringIO(),
    )

    def _boom(_value: object) -> object:
        raise RuntimeError("audit scrubber crash")

    monkeypatch.setattr("infrastructure.observability.security_audit.scrub_mapping", _boom)
    adapter.emit_security_audit(
        SecurityAuditEvent(
            event_type="security.auth.failed",
            severity="HIGH",
            surface="api",
            target_resource="/api/v1/audit",
            outcome="DENIED",
        )
    )
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] == 1
    assert isinstance(adapter.external_adapter, OTelTelemetryAdapter)
    prom_text = adapter.external_adapter.render_prometheus_metrics()
    assert 'clausecheck_telemetry_scrubber_dropped_total{channel="siem"} 1.0' in prom_text
    adapter.shutdown()
