"""End-to-end tests for allowlisted Cloud CORS, security headers, and fail-closed API auth."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

import httpx
import pytest
from pydantic import SecretStr

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.prefilter import PrefilterAssessment
from domain.ports.telemetry import TelemetrySurface
from infrastructure.config import SecuritySettings
from infrastructure.entrypoints.api.app import create_app
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner

_ALLOWED_ORIGIN = "https://danielfer092.github.io"
_BLOCKED_ORIGIN = "https://evil.example"
_DEMO_API_KEY = "e2e-demo-api-key-99"


class _E2ECleanShortCircuitEngine:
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
        _ = (code_excerpts, force_llm_audit, surface)
        return AuditReport(
            tenant_id=tenant_id,
            audit_date=audit_date,
            repository_name=assessment.repository_root_name,
            short_circuited=True,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=GroundingStatus.SHORT_CIRCUITED,
            needs_human_review=False,
            prefilter_assessment=assessment,
        )


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_cloud_demo_cors_allowlist_preflight_audit_and_auth_boundaries() -> None:
    app = create_app(
        audit_engine=_E2ECleanShortCircuitEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            environment="production",
            api_keys_json=SecretStr(f'{{"{_DEMO_API_KEY}":"acme_corp"}}'),
            cors_allowed_origins=[_ALLOWED_ORIGIN],
            enable_hsts=True,
        ),
    )

    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(transport=transport, base_url="https://clausecheck-api.example")
    try:
        # 1. Allowed origin OPTIONS preflight succeeds with exact origin & defensive headers.
        preflight = await client.options(
            "/api/v1/audit",
            headers={
                "Origin": _ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,X-API-Key",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == _ALLOWED_ORIGIN
        assert preflight.headers.get("access-control-allow-credentials") != "true"
        assert preflight.headers.get("x-content-type-options") == "nosniff"
        assert preflight.headers.get("x-frame-options") == "DENY"
        assert preflight.headers.get("cache-control") == "no-store"
        assert preflight.headers.get("content-security-policy") == "default-src 'none'"
        assert "strict-transport-security" in preflight.headers

        # 2. Disallowed origin receives no Access-Control-Allow-Origin on OPTIONS or POST.
        disallowed_opt = await client.options(
            "/api/v1/audit",
            headers={
                "Origin": _BLOCKED_ORIGIN,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in disallowed_opt.headers

        payload = {
            "tenant_id": "acme_corp",
            "audit_date": "2026-08-02",
            "tenant_approved_providers": ["gemini"],
            "inline_payload": {
                "repository_name": "clean-utility-e2e",
                "files": [
                    {
                        "path": "formatter.py",
                        "content": (
                            "def format_eur(amount: float) -> str:\n"
                            "    return f'{amount:.2f} EUR'\n"
                        ),
                    }
                ],
            },
        }

        disallowed_post = await client.post(
            "/api/v1/audit",
            headers={"Origin": _BLOCKED_ORIGIN, "X-API-Key": _DEMO_API_KEY},
            json=payload,
        )
        assert "access-control-allow-origin" not in disallowed_post.headers

        # 3. Allowed origin POST /api/v1/audit returns short-circuited report & zero secret leaks.
        allowed_post = await client.post(
            "/api/v1/audit",
            headers={"Origin": _ALLOWED_ORIGIN, "X-API-Key": _DEMO_API_KEY},
            json=payload,
        )
        assert allowed_post.status_code == 200
        assert allowed_post.headers.get("access-control-allow-origin") == _ALLOWED_ORIGIN
        body = allowed_post.json()
        assert body["short_circuited"] is True
        assert body["overall_risk_level"] == "MINIMAL"
        assert body["grounding_status"] == "SHORT_CIRCUITED"
        assert _DEMO_API_KEY not in allowed_post.text
        assert "postgresql" not in allowed_post.text.lower()

        # 4. Missing/invalid X-API-Key -> 401; cross-tenant mismatch -> 403, zero leaks.
        unauth_resp = await client.post(
            "/api/v1/audit",
            headers={"Origin": _ALLOWED_ORIGIN, "X-API-Key": "wrong-key"},
            json=payload,
        )
        assert unauth_resp.status_code == 401
        assert _DEMO_API_KEY not in unauth_resp.text

        cross_tenant_payload = dict(payload, tenant_id="other_tenant")
        cross_tenant_resp = await client.post(
            "/api/v1/audit",
            headers={"Origin": _ALLOWED_ORIGIN, "X-API-Key": _DEMO_API_KEY},
            json=cross_tenant_payload,
        )
        assert cross_tenant_resp.status_code == 403
        assert _DEMO_API_KEY not in cross_tenant_resp.text
    finally:
        await client.aclose()
