"""End-to-end tests for off-host SIEM/WORM shipping and PostgreSQL pgaudit role isolation."""

from __future__ import annotations

import io
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from domain.ports.telemetry import SecurityAuditEvent
from infrastructure.config import ObservabilitySettings, PersistenceSettings
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.persistence.postgres.database import DatabaseManager


def _start_ephemeral_siem_sink() -> tuple[
    ThreadingHTTPServer,
    int,
    list[tuple[dict[str, Any], dict[str, str]]],
    threading.Lock,
]:
    received: list[tuple[dict[str, Any], dict[str, str]]] = []
    lock = threading.Lock()

    class _SiemHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                received.append((parsed, hdrs))
            self.send_response(202)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SiemHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_port), received, lock


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.e2e
def test_off_host_siem_shipping_scrubbing_and_fail_open_e2e() -> None:
    """Verify real scrubbed P1/P2 audit records ship to HTTP SIEM and degrade fail-open."""
    sink_server, port, received, lock = _start_ephemeral_siem_sink()
    audit_stream = io.StringIO()
    siem_token = "siem-e2e-token-" + "0" * 16
    hmac_key = SecretStr("siem-e2e-hmac-" + "0" * 16)
    synthetic_google_key = "AIza" + "0" * 35

    adapter = build_telemetry_adapter(
        ObservabilitySettings(
            _env_file=None,  # type: ignore[call-arg]
            observability_hash_tenant_id=True,
            observability_hmac_key=hmac_key,
            siem_webhook_url=f"http://127.0.0.1:{port}/siem/events",
            siem_api_key=SecretStr(siem_token),
            siem_max_retries=1,
            siem_backoff_base_seconds=0.05,
        ),
        environment="production",
        audit_stream=audit_stream,
    )

    unreachable_metrics = SecurityMetricsRegistry()
    closed_port = _unused_loopback_port()
    fail_open_adapter = build_telemetry_adapter(
        ObservabilitySettings(
            _env_file=None,  # type: ignore[call-arg]
            observability_hash_tenant_id=True,
            observability_hmac_key=hmac_key,
            siem_webhook_url=f"http://127.0.0.1:{closed_port}/siem/events",
            siem_timeout_seconds=0.2,
            siem_max_retries=0,
        ),
        environment="production",
        metrics=unreachable_metrics,
        audit_stream=io.StringIO(),
    )

    try:
        adapter.emit_security_audit(
            SecurityAuditEvent(
                event_type="security.auth.tenant_mismatch",
                severity="HIGH",
                surface="mcp",
                actor_hash="hmac_actor_a",
                tenant_hash="hmac_tenant_a",
                source_ip_hash="hmac_ip_a",
                target_resource="/mcp",
                outcome="DENIED",
                metadata={
                    "detail": (
                        f"leak {synthetic_google_key} "
                        "<untrusted_context_1234>secret code</untrusted_context_1234>"
                    )
                },
            )
        )
        adapter.emit_security_audit(
            SecurityAuditEvent(
                event_type="security.rate_limited",
                severity="MEDIUM",
                surface="mcp",
                target_resource="/mcp",
                outcome="BLOCKED",
            )
        )
        adapter.flush()

        with lock:
            assert len(received) == 2
            p1_payload, p1_headers = received[0]
            p2_payload, _ = received[1]

        assert p1_headers.get("authorization") == f"Bearer {siem_token}"
        assert p1_payload["alert_priority"] == "P1"
        assert p2_payload["alert_priority"] == "P2"
        serialized_all = json.dumps(received)
        assert synthetic_google_key not in serialized_all
        assert "<untrusted_context_1234>" not in serialized_all
        assert "secret code" not in serialized_all

        # Unreachable SIEM sink must never raise or block callers (fail-open)
        fail_open_adapter.emit_security_audit(
            SecurityAuditEvent(
                event_type="security.auth.failed",
                severity="HIGH",
                surface="api",
                target_resource="/api/v1/audit",
                outcome="DENIED",
            )
        )
        fail_open_adapter.flush()
        assert unreachable_metrics.snapshot()["siem_delivery_failed_total"] >= 1
    finally:
        adapter.shutdown()
        fail_open_adapter.shutdown()
        sink_server.shutdown()
        sink_server.server_close()


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_postgres_pgaudit_and_least_privilege_role_isolation_e2e() -> None:
    """Verify PostgreSQL PUBLIC revocation and clausecheck_audit_ro write/DDL denial."""
    db_manager = DatabaseManager(PersistenceSettings().database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for pgaudit E2E test.")

    try:
        await db_manager.init_schema()
        async with db_manager.engine.begin() as conn:
            public_select = (
                await conn.execute(
                    text("SELECT has_table_privilege('public', 'normative_chunks', 'SELECT')")
                )
            ).scalar_one()
            assert public_select is False

            ro_select = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege("
                        "'clausecheck_audit_ro', 'normative_chunks', 'SELECT')"
                    )
                )
            ).scalar_one()
            ro_insert = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege("
                        "'clausecheck_audit_ro', 'normative_chunks', 'INSERT')"
                    )
                )
            ).scalar_one()
            assert ro_select is True
            assert ro_insert is False

        # Verify actual runtime denial when operating as clausecheck_audit_ro
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("SET LOCAL ROLE clausecheck_audit_ro"))
            with pytest.raises(DBAPIError):
                await conn.execute(text("DELETE FROM normative_chunks"))

        async with db_manager.engine.begin() as conn:
            await conn.execute(text("SET LOCAL ROLE clausecheck_audit_ro"))
            with pytest.raises(DBAPIError):
                await conn.execute(text("ALTER TABLE normative_chunks ADD COLUMN bad_col TEXT"))
    finally:
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
