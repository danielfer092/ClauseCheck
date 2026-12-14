"""Unit tests for hardened FastAPI audit REST API (GET /health, POST /api/v1/audit)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import date

import httpx
from pydantic import SecretStr

from domain.entities.audit import AuditReport, GroundingStatus, InlineRepositoryPayload
from domain.entities.audit_finding import RiskLevel
from domain.entities.prefilter import PrefilterAssessment, RepositoryScanSnapshot
from domain.exceptions import LLMProviderError
from domain.ports.telemetry import TelemetrySurface
from infrastructure.config import AuditEngineSettings, ObservabilitySettings, SecuritySettings
from infrastructure.entrypoints.api.app import create_app
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner


class _StubAuditEngine:
    def __init__(self, *, error: Exception | None = None) -> None:
        self._error = error

    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
        surface: TelemetrySurface = "api",
    ) -> AuditReport:
        _ = surface
        if self._error is not None:
            raise self._error
        return AuditReport(
            tenant_id=tenant_id,
            audit_date=audit_date,
            repository_name=assessment.repository_root_name,
            short_circuited=not assessment.requires_llm_audit and not force_llm_audit,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=(
                GroundingStatus.SHORT_CIRCUITED
                if not assessment.requires_llm_audit and not force_llm_audit
                else GroundingStatus.VERIFIED
            ),
            needs_human_review=assessment.needs_human_review,
            escalation_reasons=list(assessment.escalation_reasons),
            prefilter_assessment=assessment,
        )


def _assert_security_headers(response: httpx.Response) -> None:
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert response.headers.get("cache-control") == "no-store"
    assert response.headers.get("content-security-policy") == "default-src 'none'"
    assert response.headers.get("referrer-policy") == "no-referrer"


async def test_health_and_production_openapi_docs_disabled() -> None:
    """Production defaults disable OpenAPI docs and emit all 5 defensive HTTP headers."""
    prod_app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(_env_file=None, environment="production"),  # type: ignore[call-arg]
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app),
        base_url="http://testserver",
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert "database_url" not in health.text
        _assert_security_headers(health)

        for doc_path in ("/docs", "/redoc", "/openapi.json"):
            doc_resp = await client.get(doc_path)
            assert doc_resp.status_code == 404
            _assert_security_headers(doc_resp)

    dev_app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(_env_file=None, environment="development"),  # type: ignore[call-arg]
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=dev_app),
        base_url="http://testserver",
    ) as client:
        openapi_resp = await client.get("/openapi.json")
        assert openapi_resp.status_code == 200
        _assert_security_headers(openapi_resp)


async def test_post_audit_accepts_assessment_and_inline_payload() -> None:
    """POST /api/v1/audit returns verified AuditReport for assessment and inline payloads."""
    app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"prod-key-acme": "acme_corp"})),
        ),
    )
    auth_headers = {"X-API-Key": "prod-key-acme"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp_assessment = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "acme_corp",
                "audit_date": "2026-08-02",
                "prefilter_assessment": {
                    "repository_root_name": "clean-repo",
                    "scanned_python_files": 2,
                    "requires_llm_audit": False,
                    "needs_human_review": False,
                },
            },
        )
        assert resp_assessment.status_code == 200
        body = resp_assessment.json()
        assert body["short_circuited"] is True
        assert body["grounding_status"] == "SHORT_CIRCUITED"
        _assert_security_headers(resp_assessment)

        resp_inline = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "acme_corp",
                "audit_date": "2026-08-02",
                "inline_payload": {
                    "repository_name": "ai-service",
                    "files": [
                        {"path": "app.py", "content": "import openai\n"},
                    ],
                },
            },
        )
        assert resp_inline.status_code == 200
        assert resp_inline.json()["short_circuited"] is False
        assert resp_inline.json()["grounding_status"] == "VERIFIED"


async def test_post_audit_rejects_path_traversal_bad_tenant_oversized_and_sanitizes_5xx() -> None:
    """Reject extra repository_path, bad tenant_id, oversized payload (413), sanitize 5xx."""

    class _SpyInlineScanner:
        async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
            return RepositoryScanSnapshot(repository_root_name="unused", scanned_python_files=0)

    app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=_SpyInlineScanner(),
        engine_settings=AuditEngineSettings(
            _env_file=None,  # type: ignore[call-arg]
            audit_max_inline_files=2,
            audit_max_inline_file_bytes=1024,
            audit_max_inline_total_bytes=1500,
        ),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"prod-key-acme": "acme_corp"})),
        ),
    )
    auth_headers = {"X-API-Key": "prod-key-acme"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        extra_field = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "acme_corp",
                "repository_path": "/etc/passwd",
            },
        )
        assert extra_field.status_code == 422

        bad_tenant = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "../admin",
                "prefilter_assessment": {
                    "repository_root_name": "clean-repo",
                    "scanned_python_files": 1,
                    "requires_llm_audit": False,
                    "needs_human_review": False,
                },
            },
        )
        assert bad_tenant.status_code == 422

        oversized = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "acme_corp",
                "inline_payload": {
                    "repository_name": "big",
                    "files": [{"path": "app.py", "content": "x = 1\n" * 300}],
                },
            },
        )
        assert oversized.status_code == 413

    secret_leak = "sk-secret-provider-key-999"
    failing_app = create_app(
        audit_engine=_StubAuditEngine(
            error=LLMProviderError(f"Upstream outage with {secret_leak}")
        ),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"prod-key-acme": "acme_corp"})),
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=failing_app),
        base_url="http://testserver",
    ) as client:
        err_resp = await client.post(
            "/api/v1/audit",
            headers=auth_headers,
            json={
                "tenant_id": "acme_corp",
                "prefilter_assessment": {
                    "repository_root_name": "repo",
                    "scanned_python_files": 1,
                    "requires_llm_audit": True,
                    "needs_human_review": False,
                },
            },
        )
        assert err_resp.status_code == 502
        assert secret_leak not in err_resp.text
        assert "Traceback" not in err_resp.text
        assert err_resp.json()["error_code"] == "UPSTREAM_PROVIDER_ERROR"


async def test_metrics_endpoint_gating_and_lifespan_shutdown() -> None:
    """/metrics returns 404 when disabled and requires bearer token in production when enabled."""
    from fastapi.testclient import TestClient

    disabled_app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(_env_file=None, environment="production"),  # type: ignore[call-arg]
        observability_settings=ObservabilitySettings(_env_file=None),  # type: ignore[call-arg]
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=disabled_app),
        base_url="http://testserver",
    ) as client:
        assert (await client.get("/metrics")).status_code == 404

    metrics_token = "metrics_" + ("0" * 24)
    obs_enabled = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_metrics_enabled=True,
        observability_metrics_token=SecretStr(metrics_token),
    )
    enabled_app = create_app(
        audit_engine=_StubAuditEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"prod-key-acme": "acme_corp"})),
        ),
        observability_settings=obs_enabled,
    )
    with TestClient(enabled_app) as sync_client:
        unauth = sync_client.get("/metrics")
        assert unauth.status_code == 401
        wrong = sync_client.get("/metrics", headers={"Authorization": "Bearer wrong"})
        assert wrong.status_code == 401
        ok = sync_client.get("/metrics", headers={"Authorization": f"Bearer {metrics_token}"})
        assert ok.status_code == 200
        assert "clausecheck_" in ok.text
        assert metrics_token not in ok.text
