"""Unit tests for Sprint 4 ObservabilitySettings, TLS/SSRF, HMAC, and /metrics guards."""

from __future__ import annotations

import pytest
from pydantic import SecretStr

from domain.exceptions import ObservabilityConfigError
from infrastructure.config import ObservabilitySettings


def test_observability_settings_mode0_defaults() -> None:
    """ObservabilitySettings defaults to Mode 0 (external telemetry disabled, stderr audit)."""
    settings = ObservabilitySettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.observability_hash_tenant_id is False
    assert settings.observability_hmac_key is None
    assert settings.otel_exporter_otlp_endpoint is None
    assert settings.otel_service_name == "clausecheck"
    assert settings.otel_export_timeout_seconds == 2.0
    assert settings.observability_metrics_enabled is False
    assert settings.observability_metrics_token is None
    assert settings.sentry_dsn is None
    assert settings.sentry_traces_sample_rate == 0.0
    assert settings.observability_llm_backend == "none"
    assert settings.security_audit_stream == "stderr"
    assert settings.security_audit_log_file is None
    settings.validate_for_environment("production")
    settings.validate_for_environment("development")


@pytest.mark.parametrize(
    "bad_url",
    ["file:///etc/passwd", "ftp://collector.internal:4318", "http:///missing-host"],
)
def test_observability_settings_rejects_ssrf_and_non_http_urls(bad_url: str) -> None:
    """Anti-SSRF URL validation rejects non-HTTP schemes and missing hosts."""
    with pytest.raises(ObservabilityConfigError):
        ObservabilitySettings(
            _env_file=None,  # type: ignore[call-arg]
            otel_exporter_otlp_endpoint=bad_url,
        )


def test_observability_settings_enforces_production_tls_for_non_loopback() -> None:
    """Production mode rejects plain http:// outside loopback while permitting localhost."""
    remote_http = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        otel_exporter_otlp_endpoint="http://otel.example.com:4318",
    )
    remote_http.validate_for_environment("development")
    with pytest.raises(ObservabilityConfigError):
        remote_http.validate_for_environment("production")

    for local_url in (
        "http://127.0.0.1:4318",
        "http://localhost:3001",
        "http://[::1]:4318",
        "https://otel.example.com:4318",
    ):
        valid = ObservabilitySettings(
            _env_file=None,  # type: ignore[call-arg]
            otel_exporter_otlp_endpoint=local_url,
        )
        valid.validate_for_environment("production")

    remote_langfuse_http = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_llm_backend="langfuse",
        langfuse_host="http://langfuse.example.com",
        langfuse_public_key="pk-lf-0000",
        langfuse_secret_key=SecretStr("sk-lf-" + ("0" * 16)),
    )
    with pytest.raises(ObservabilityConfigError):
        remote_langfuse_http.validate_for_environment("production")


def test_observability_settings_fail_closed_hmac_metrics_and_llm_credentials() -> None:
    """Missing HMAC key, /metrics token in prod, or incomplete LLM credentials fail closed."""
    hmac_missing = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_hash_tenant_id=True,
        observability_hmac_key=None,
    )
    with pytest.raises(ObservabilityConfigError):
        hmac_missing.validate_for_environment("development")

    metrics_no_token = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_metrics_enabled=True,
    )
    metrics_no_token.validate_for_environment("development")
    with pytest.raises(ObservabilityConfigError):
        metrics_no_token.validate_for_environment("production")

    incomplete_langfuse = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_llm_backend="langfuse",
        langfuse_host="https://cloud.langfuse.com",
    )
    with pytest.raises(ObservabilityConfigError):
        incomplete_langfuse.validate_for_environment("production")

    incomplete_langsmith = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_llm_backend="langsmith",
    )
    with pytest.raises(ObservabilityConfigError):
        incomplete_langsmith.validate_for_environment("development")


@pytest.mark.parametrize(
    "bad_log_path",
    [
        "../outside.log",
        "logs/../../etc/passwd",
        "/var/log/clausecheck.log",
        "C:\\temp\\audit.log",
        "audit.log",
    ],
)
def test_observability_settings_rejects_audit_log_paths_outside_logs_dir(
    bad_log_path: str,
) -> None:
    """security_audit_log_file must stay strictly inside logs/ without path traversal."""
    with pytest.raises(ObservabilityConfigError):
        ObservabilitySettings(
            _env_file=None,  # type: ignore[call-arg]
            security_audit_log_file=bad_log_path,
        )

    ok = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        security_audit_log_file="logs/security_audit.jsonl",
    )
    assert ok.security_audit_log_file == "logs/security_audit.jsonl"
