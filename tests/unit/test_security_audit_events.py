"""Unit tests for SecurityMetricsRegistry, NoOpTelemetryAdapter, and SecurityAuditEmitter."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from domain.exceptions import ObservabilityConfigError
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.noop import NoOpTelemetryAdapter
from infrastructure.observability.security_audit import SecurityAuditEmitter


def test_security_metrics_registry_preserves_seven_initial_keys_and_sprint4() -> None:
    """Fresh registry keeps exact 7 Sprint 3 keys and lazily tracks Sprint 4 counters."""
    registry = SecurityMetricsRegistry()
    assert set(registry.snapshot().keys()) == {
        "audit_requests_total",
        "audit_short_circuited_total",
        "auth_failures_total",
        "rate_limited_total",
        "prompt_breakout_neutralized_total",
        "citation_retries_total",
        "citation_rejected_total",
    }
    registry.increment("tenant_403_total", amount=2)
    registry.increment("telemetry_scrubber_dropped_total")
    snap = registry.snapshot()
    assert snap["tenant_403_total"] == 2
    assert snap["telemetry_scrubber_dropped_total"] == 1


def test_noop_telemetry_adapter_satisfies_port_and_mirrors_metrics() -> None:
    """NoOpTelemetryAdapter conforms to TelemetryPort with zero network I/O."""
    metrics = SecurityMetricsRegistry()
    adapter = NoOpTelemetryAdapter(metrics=metrics)
    assert isinstance(adapter, TelemetryPort)

    with adapter.start_span("clausecheck.audit.request", attributes={"surface": "cli"}) as span:
        span.set_attribute("short_circuited", True)
        span.record_exception(RuntimeError("ignored"))

    adapter.record_audit_request(
        surface="cli",
        duration_seconds=0.02,
        short_circuited=True,
        grounding_status="SHORT_CIRCUITED",
    )
    adapter.record_security_event(event_type="auth_401")
    adapter.record_security_event(event_type="tenant_403")
    adapter.record_security_event(event_type="prompt_injection", amount=2)
    adapter.record_security_event(event_type="citation_quarantined")
    assert adapter.get_llm_callbacks() == ()
    adapter.flush()
    adapter.shutdown()

    snap = metrics.snapshot()
    assert snap["audit_requests_total"] == 1
    assert snap["audit_short_circuited_total"] == 1
    assert snap["auth_failures_total"] == 2
    assert snap["tenant_403_total"] == 1
    assert snap["prompt_breakout_neutralized_total"] == 2
    assert snap["citation_rejected_total"] == 1


def test_security_audit_emitter_writes_scrubbed_json_to_stderr_by_default(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """SecurityAuditEmitter writes unsampled scrubbed JSON to stderr without polluting stdout."""
    err_buf = io.StringIO()
    emitter = SecurityAuditEmitter(stream_name="stderr", stream=err_buf)

    fake_token = "AIza" + ("0" * 16)
    event = SecurityAuditEvent(
        event_type="admin.corpus.ingested",
        severity="MEDIUM",
        surface="cli",
        actor_hash="system",
        tenant_hash="global",
        source_ip_hash="local",
        target_resource="normative_chunks",
        outcome="SUCCESS",
        trace_id="0" * 32,
        metadata={
            "chunks_persisted": 43,
            "leaked_hint": f"GOOGLE_API_KEY={fake_token}",
        },
    )
    emitter.emit(event)

    captured = capsys.readouterr()
    assert captured.out == ""
    raw_line = err_buf.getvalue().strip()
    parsed = json.loads(raw_line)
    assert parsed["logger"] == "clausecheck.security.audit"
    assert parsed["event_type"] == "admin.corpus.ingested"
    assert parsed["severity"] == "MEDIUM"
    assert parsed["surface"] == "cli"
    assert parsed["trace_id"] == "0" * 32
    assert parsed["metadata"]["chunks_persisted"] == 43
    assert fake_token not in raw_line
    assert "[REDACTED]" in parsed["metadata"]["leaked_hint"]


def test_security_audit_emitter_rotates_inside_logs_and_fails_closed_on_scrubber_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Optional file rotation stays under logs/ and scrubber exceptions drop fail-closed."""
    with pytest.raises(ObservabilityConfigError):
        SecurityAuditEmitter(
            stream_name="stderr",
            stream=io.StringIO(),
            log_file_path="../escape.jsonl",
            workspace_root=tmp_path,
        )

    metrics = SecurityMetricsRegistry()
    out_buf = io.StringIO()
    emitter = SecurityAuditEmitter(
        stream_name="stderr",
        stream=out_buf,
        log_file_path="logs/audit_test.jsonl",
        workspace_root=tmp_path,
        metrics=metrics,
    )
    ok_event = SecurityAuditEvent(
        event_type="security.auth.tenant_mismatch",
        severity="HIGH",
        surface="api",
        target_resource="/api/v1/audit",
        outcome="DENIED",
    )
    emitter.emit(ok_event)
    emitter.close()
    assert (tmp_path / "logs" / "audit_test.jsonl").exists()

    def _boom(_value: object) -> object:
        raise RuntimeError("scrubber crash")

    monkeypatch.setattr("infrastructure.observability.security_audit.scrub_mapping", _boom)
    buf_fail = io.StringIO()
    failing_emitter = SecurityAuditEmitter(stream_name="stderr", stream=buf_fail, metrics=metrics)
    failing_emitter.emit(ok_event)
    assert buf_fail.getvalue() == ""
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] == 1
