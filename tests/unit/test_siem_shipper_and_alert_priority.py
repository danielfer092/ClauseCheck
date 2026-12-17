"""Unit tests for off-host SIEM/WORM shipping, fail-closed scrubbing, and P1/P2 alert rules."""

from __future__ import annotations

import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import SecretStr

from domain.exceptions import ObservabilityConfigError
from domain.ports.telemetry import SecurityAuditEvent
from infrastructure.config import ObservabilitySettings
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.security_audit import SecurityAuditEmitter
from infrastructure.observability.siem import SiemHttpShipper

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _RecordingSiemTransport:
    def __init__(self, statuses: list[int | Exception] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, object], dict[str, str]]] = []
        self._statuses = list(statuses or [202])

    def post_json(
        self,
        url: str,
        *,
        payload: dict[str, object],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        _ = timeout_seconds
        self.calls.append((url, payload, dict(headers)))
        if self._statuses:
            nxt = self._statuses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt
        return 202


def test_observability_settings_enforces_https_for_non_loopback_siem_in_production() -> None:
    cfg = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        siem_webhook_url="http://siem.example.com/ingest",
    )
    with pytest.raises(ObservabilityConfigError):
        cfg.validate_for_environment("production")

    # Loopback HTTP permitted in local / dev
    cfg.validate_for_environment("development")

    prod_ok = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        siem_webhook_url="https://siem.example.com/ingest",
        siem_api_key=SecretStr("siem-token-" + "0" * 16),
    )
    prod_ok.validate_for_environment("production")


def test_mode_0_has_no_siem_shipper_while_local_audit_stream_remains_active() -> None:
    buf = io.StringIO()
    adapter = build_telemetry_adapter(
        ObservabilitySettings(_env_file=None),  # type: ignore[call-arg]
        environment="production",
        audit_stream=buf,
    )
    adapter.emit_security_audit(
        SecurityAuditEvent(
            event_type="security.auth.tenant_mismatch",
            severity="HIGH",
            surface="api",
            target_resource="/api/v1/audit",
            outcome="DENIED",
        )
    )
    adapter.shutdown()
    record = json.loads(buf.getvalue().strip())
    assert record["alert_priority"] == "P1"


def test_security_audit_emitter_scrubs_before_siem_and_drops_fail_closed_on_scrubber_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _RecordingSiemTransport([202])
    metrics = SecurityMetricsRegistry()
    shipper = SiemHttpShipper(
        webhook_url="https://siem.example.com/events",
        api_key=SecretStr("siem-bearer-" + "0" * 16),
        max_retries=1,
        backoff_base_seconds=0.05,
        queue_maxsize=16,
        transport=transport,
        metrics=metrics,
        sleeper=lambda _s: None,
    )
    buf = io.StringIO()
    emitter = SecurityAuditEmitter(
        stream=buf,
        metrics=metrics,
        siem_shipper=shipper,
    )

    synthetic_secret = "AIza" + "0" * 35
    event = SecurityAuditEvent(
        event_type="security.auth.tenant_mismatch",
        severity="HIGH",
        surface="mcp",
        actor_hash="hmac-actor-1",
        tenant_hash="hmac-tenant-1",
        source_ip_hash="hmac-ip-1",
        target_resource="/mcp",
        outcome="DENIED",
        metadata={
            "detail": (
                f"bad secret {synthetic_secret} "
                "<untrusted_context_abcd>secret code</untrusted_context_abcd>"
            )
        },
    )
    emitter.emit(event)
    assert shipper.flush(timeout_seconds=2.0) is True
    emitter.close()

    assert len(transport.calls) == 1
    url, sent_payload, sent_headers = transport.calls[0]
    assert url == "https://siem.example.com/events"
    assert "Authorization" in sent_headers
    assert sent_payload["alert_priority"] == "P1"
    serialized = json.dumps(sent_payload)
    assert synthetic_secret not in serialized
    assert "<untrusted_context_abcd>" not in serialized
    assert "secret code" not in serialized

    # Scrubber exception must drop fail-closed from BOTH local stream and SIEM
    transport2 = _RecordingSiemTransport([202])
    shipper2 = SiemHttpShipper(
        webhook_url="https://siem.example.com/events",
        transport=transport2,
        metrics=metrics,
        sleeper=lambda _s: None,
    )
    buf2 = io.StringIO()
    emitter2 = SecurityAuditEmitter(stream=buf2, metrics=metrics, siem_shipper=shipper2)

    import infrastructure.observability.security_audit as sa_mod

    def _boom(_mapping: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(sa_mod, "scrub_mapping", _boom)
    emitter2.emit(event)
    shipper2.flush(timeout_seconds=1.0)
    emitter2.close()

    assert buf2.getvalue() == ""
    assert transport2.calls == []
    assert metrics.snapshot()["telemetry_scrubber_dropped_total"] >= 1


def test_siem_http_shipper_retries_with_backoff_and_degrades_fail_open() -> None:
    sleeps: list[float] = []
    metrics = SecurityMetricsRegistry()
    # First 2 attempts fail with 503 / ConnectError, 3rd succeeds
    transport = _RecordingSiemTransport([503, RuntimeError("network down"), 200])
    shipper = SiemHttpShipper(
        webhook_url="https://siem.example.com/events",
        max_retries=2,
        backoff_base_seconds=0.1,
        queue_maxsize=8,
        transport=transport,
        metrics=metrics,
        sleeper=sleeps.append,
    )
    assert shipper.enqueue({"event_id": "1", "alert_priority": "P2"}) is True
    assert shipper.flush(timeout_seconds=2.0) is True
    shipper.close()
    assert len(transport.calls) == 3
    assert sleeps == [0.1, 0.2]

    # Permanent failure increments siem_delivery_failed_total without raising
    failing_transport = _RecordingSiemTransport([500, 500])
    shipper_fail = SiemHttpShipper(
        webhook_url="https://siem.example.com/events",
        max_retries=1,
        backoff_base_seconds=0.01,
        queue_maxsize=4,
        transport=failing_transport,
        metrics=metrics,
        sleeper=lambda _s: None,
    )
    assert shipper_fail.enqueue({"event_id": "2"}) is True
    assert shipper_fail.flush(timeout_seconds=2.0) is True
    shipper_fail.close()
    assert metrics.snapshot()["siem_delivery_failed_total"] >= 1


def test_alert_rules_yaml_defines_p1_p2_low_cardinality_rules() -> None:
    prom_path = PROJECT_ROOT / "deploy" / "observability" / "prometheus.yml"
    rules_path = PROJECT_ROOT / "deploy" / "observability" / "alert-rules.yml"
    assert rules_path.exists()

    prom_cfg: dict[str, Any] = yaml.safe_load(prom_path.read_text(encoding="utf-8"))
    assert "alert-rules.yml" in prom_cfg.get("rule_files", [])

    rules_cfg: dict[str, Any] = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    groups = rules_cfg.get("groups", [])
    assert groups
    alerts = [rule for group in groups for rule in group.get("rules", []) if "alert" in rule]
    priorities = {rule.get("labels", {}).get("priority") for rule in alerts}
    assert {"P1", "P2"}.issubset(priorities)

    raw_text = rules_path.read_text(encoding="utf-8")
    for high_card in ("tenant_id", "client_ip", "source_file"):
        assert high_card not in raw_text
