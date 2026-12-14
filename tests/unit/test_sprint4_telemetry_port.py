"""Unit tests for Sprint 4 TelemetryPort, SecurityAuditEvent, and domain purity."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from domain.exceptions import DomainError, ObservabilityConfigError
from domain.ports import (
    AuditEngine,
    SecurityAuditEvent,
    TelemetryPort,
    TelemetrySpanHandle,
)


def test_observability_config_error_inherits_domain_error() -> None:
    """ObservabilityConfigError must inherit from DomainError."""
    err = ObservabilityConfigError("invalid telemetry setting")
    assert isinstance(err, DomainError)


def test_security_audit_event_enforces_utc_immutability_and_extra_forbid() -> None:
    """SecurityAuditEvent normalizes naive datetimes to UTC, strips strings, and forbids extras."""
    naive = datetime(2026, 12, 14, 18, 0, 0)
    event = SecurityAuditEvent(
        event_type="  admin.corpus.ingested  ",
        severity="MEDIUM",
        surface="cli",
        target_resource="  normative_chunks  ",
        outcome="SUCCESS",
        timestamp_utc=naive,
        metadata={"chunks_persisted": 42},
    )
    assert event.event_type == "admin.corpus.ingested"
    assert event.target_resource == "normative_chunks"
    assert event.timestamp_utc.tzinfo == UTC
    assert event.actor_hash == "system"
    assert event.tenant_hash == "global"
    assert event.source_ip_hash == "local"

    offset_tz = timezone(timedelta(hours=2))
    offset_event = SecurityAuditEvent(
        event_type="security.auth.failed",
        severity="HIGH",
        surface="api",
        target_resource="/api/v1/audit",
        outcome="DENIED",
        timestamp_utc=datetime(2026, 12, 14, 20, 0, 0, tzinfo=offset_tz),
    )
    assert offset_event.timestamp_utc == datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)

    with pytest.raises(ValidationError):
        event.event_type = "mutated"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        SecurityAuditEvent(
            event_type="   ",
            severity="LOW",
            surface="api",
            target_resource="res",
            outcome="SUCCESS",
        )

    with pytest.raises(ValidationError):
        SecurityAuditEvent(
            event_type="security.auth.failed",
            severity="HIGH",
            surface="api",
            target_resource="/api/v1/audit",
            outcome="DENIED",
            unexpected_field="nope",  # type: ignore[call-arg]
        )


def test_telemetry_port_and_span_handle_protocols_expose_expected_methods() -> None:
    """TelemetryPort and TelemetrySpanHandle expose exact runtime-checkable contracts."""
    expected_port_methods = {
        "start_span",
        "record_audit_request",
        "record_stage_duration",
        "record_http_error",
        "record_security_event",
        "emit_security_audit",
        "record_llm_usage",
        "capture_exception",
        "get_llm_callbacks",
        "flush",
        "shutdown",
    }
    for method_name in expected_port_methods:
        assert callable(getattr(TelemetryPort, method_name, None))

    assert callable(getattr(TelemetrySpanHandle, "set_attribute", None))
    assert callable(getattr(TelemetrySpanHandle, "record_exception", None))


def test_audit_engine_port_accepts_optional_surface_defaulting_to_api() -> None:
    """AuditEngine.run_audit accepts surface='api' for backward compatibility."""
    sig = inspect.signature(AuditEngine.run_audit)
    assert "surface" in sig.parameters
    assert sig.parameters["surface"].default == "api"
