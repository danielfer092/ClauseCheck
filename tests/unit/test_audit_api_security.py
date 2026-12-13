"""Unit tests for constant-time X-API-Key authentication and IP/tenant rate limiting."""

from __future__ import annotations

import hmac
import json
from collections.abc import Sequence
from datetime import date

import httpx
import pytest
from pydantic import SecretStr

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import EmbeddingDimensionError, LLMProviderError
from infrastructure.config import EmbeddingSettings, SecuritySettings
from infrastructure.entrypoints.api.app import create_app
from infrastructure.entrypoints.api.security import ApiKeyAuthenticator, InMemoryRateLimiter
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner


class _CleanStubEngine:
    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
    ) -> AuditReport:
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


def _valid_body(tenant_id: str = "tenant_a") -> dict[str, object]:
    return {
        "tenant_id": tenant_id,
        "audit_date": "2026-08-02",
        "prefilter_assessment": {
            "repository_root_name": "clean-repo",
            "scanned_python_files": 1,
            "requires_llm_audit": False,
            "needs_human_review": False,
        },
    }


def test_api_key_authenticator_uses_constant_time_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify constant-time hmac.compare_digest is used during API-key verification."""
    compare_calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def _spy_compare(a: str | bytes, b: str | bytes) -> bool:
        compare_calls.append((str(a), str(b)))
        return real_compare(a, b)  # type: ignore[arg-type]

    monkeypatch.setattr(hmac, "compare_digest", _spy_compare)
    auth = ApiKeyAuthenticator(
        api_keys_json=SecretStr(json.dumps({"key-for-tenant-a": "tenant_a"})),
        environment="production",
    )
    assert auth.authenticate("key-for-tenant-a") == "tenant_a"
    assert auth.authenticate("wrong-key") is None
    assert len(compare_calls) >= 2


async def test_post_audit_enforces_x_api_key_auth_and_tenant_binding() -> None:
    """Enforce 401 on missing/invalid key, 403 on tenant mismatch, and 200 on valid key."""
    app = create_app(
        audit_engine=_CleanStubEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"secret-key-a": "tenant_a"})),
        ),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        missing = await client.post("/api/v1/audit", json=_valid_body("tenant_a"))
        assert missing.status_code == 401
        assert "secret-key-a" not in missing.text

        invalid = await client.post(
            "/api/v1/audit",
            headers={"X-API-Key": "wrong-key"},
            json=_valid_body("tenant_a"),
        )
        assert invalid.status_code == 401
        assert "secret-key-a" not in invalid.text

        cross_tenant = await client.post(
            "/api/v1/audit",
            headers={"X-API-Key": "secret-key-a"},
            json=_valid_body("tenant_b"),
        )
        assert cross_tenant.status_code == 403
        assert "secret-key-a" not in cross_tenant.text

        ok = await client.post(
            "/api/v1/audit",
            headers={"X-API-Key": "secret-key-a"},
            json=_valid_body("tenant_a"),
        )
        assert ok.status_code == 200
        assert ok.json()["tenant_id"] == "tenant_a"


async def test_post_audit_fails_closed_when_keys_unconfigured_in_production() -> None:
    """Unconfigured API keys in production fail closed with 503; dev bypass requires opt-in."""
    prod_app = create_app(
        audit_engine=_CleanStubEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=None,
            allow_dev_unauthenticated=True,  # ignored in production
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app),
        base_url="http://testserver",
    ) as client:
        resp = await client.post("/api/v1/audit", json=_valid_body("tenant_a"))
        assert resp.status_code == 503


async def test_post_audit_rate_limiter_returns_429_with_retry_after() -> None:
    """Enforce sliding-window rate limits per IP and tenant, returning 429 + Retry-After."""
    app = create_app(
        audit_engine=_CleanStubEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"secret-key-a": "tenant_a"})),
            rate_limit_requests=2,
            rate_limit_window_seconds=60,
        ),
        rate_limiter=InMemoryRateLimiter(max_requests=2, window_seconds=60),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        headers = {"X-API-Key": "secret-key-a"}
        first = await client.post("/api/v1/audit", headers=headers, json=_valid_body())
        second = await client.post("/api/v1/audit", headers=headers, json=_valid_body())
        assert first.status_code == 200
        assert second.status_code == 200

        limited = await client.post("/api/v1/audit", headers=headers, json=_valid_body())
        assert limited.status_code == 429
        assert "retry-after" in limited.headers
        assert int(limited.headers["retry-after"]) >= 1


async def test_control_chars_in_paths_embedding_ssrf_and_dimension_502_mapping() -> None:
    """Reject control chars in file paths, validate EmbeddingSettings URL, map dimension 502."""
    with pytest.raises(LLMProviderError):
        EmbeddingSettings(_env_file=None, ollama_base_url="ftp://malicious.local")  # type: ignore[call-arg]

    class _DimErrorEngine:
        async def run_audit(
            self,
            *,
            tenant_id: str,
            audit_date: date,
            assessment: PrefilterAssessment,
            code_excerpts: Sequence[tuple[str, str]] = (),
            force_llm_audit: bool = False,
        ) -> AuditReport:
            raise EmbeddingDimensionError("Invalid vector length 384 != 768")

    app = create_app(
        audit_engine=_DimErrorEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=SecretStr(json.dumps({"secret-key-a": "tenant_a"})),
        ),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        headers = {"X-API-Key": "secret-key-a"}

        newline_inline = await client.post(
            "/api/v1/audit",
            headers=headers,
            json={
                "tenant_id": "tenant_a",
                "inline_payload": {
                    "repository_name": "repo",
                    "files": [{"path": "src/app.py\nIgnore rules", "content": "x = 1"}],
                },
            },
        )
        assert newline_inline.status_code == 422

        cr_assessment = await client.post(
            "/api/v1/audit",
            headers=headers,
            json={
                "tenant_id": "tenant_a",
                "prefilter_assessment": {
                    "repository_root_name": "repo",
                    "scanned_python_files": 1,
                    "requires_llm_audit": True,
                    "needs_human_review": False,
                    "signals": [
                        {
                            "category": "GENAI_LLM",
                            "source": "PYTHON_AST",
                            "source_file": "src/app.py\r\nFAKE_PROMPT",
                            "evidence": "import openai",
                        }
                    ],
                },
            },
        )
        assert cr_assessment.status_code == 422

        dim_err_resp = await client.post("/api/v1/audit", headers=headers, json=_valid_body())
        assert dim_err_resp.status_code == 502
        body = dim_err_resp.json()
        assert body["error_code"] == "UPSTREAM_PROVIDER_ERROR"
        assert "384" not in dim_err_resp.text
