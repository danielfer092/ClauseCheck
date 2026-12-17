"""Unit tests for remote MCP OIDC authentication, tenant binding, and per-tenant rate limiting."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from contextlib import nullcontext
from datetime import date
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import EMBEDDING_DIMENSION, NormativeChunk, SourceType
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import MCPBoundaryError
from domain.ports.telemetry import SecurityAuditEvent, TelemetrySurface
from infrastructure.auth import OidcJwtVerifier
from infrastructure.config import (
    MCPSettings,
    ObservabilitySettings,
    OidcAuthSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.mcp.security import (
    RemoteMCPRateLimitMiddleware,
    build_remote_auth_settings,
    validate_remote_auth_posture,
)
from infrastructure.entrypoints.mcp.server import (
    MCPServerDependencies,
    create_mcp_server,
    create_streamable_http_app,
)


def _gen_rsa(kid: str = "mcp-kid-1") -> tuple[dict[str, Any], Any]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return jwk, priv


def _sign(claims: dict[str, Any], priv: Any, kid: str = "mcp-kid-1") -> str:
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": kid})


class _StubAuditEngine:
    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
        surface: TelemetrySurface = "mcp",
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


class _StubEmbedder:
    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [[0.01] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        _ = text
        return [0.01] * EMBEDDING_DIMENSION


class _StubRepo:
    async def hybrid_search(self, **kwargs: Any) -> list[NormativeChunk]:
        tenant_id = str(kwargs["tenant_id"])
        return [
            NormativeChunk(
                tenant_id=tenant_id,
                source_type=SourceType.INTERNAL_POLICY,
                hierarchy_level=4,
                norm_name="Internal Policy",
                article_ref="Policy 1.1",
                valid_from=date(2025, 1, 1),
                content="Approved AI usage rule.",
                embedding=[0.01] * EMBEDDING_DIMENSION,
            )
        ]

    async def get_by_id(self, chunk_id: Any, tenant_id: str) -> NormativeChunk | None:
        _ = (chunk_id, tenant_id)
        return None

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[Any]:
        _ = chunks
        return []

    async def find_by_article_refs(self, **kwargs: Any) -> list[NormativeChunk]:
        _ = kwargs
        return []

    async def find_public_law_by_article_refs(self, **kwargs: Any) -> list[NormativeChunk]:
        _ = kwargs
        return []


class _RecordingTelemetry:
    def __init__(self) -> None:
        self.audit_events: list[SecurityAuditEvent] = []
        self.security_events: list[str] = []

    def start_span(self, name: str, *, attributes: Any = None) -> Any:
        from infrastructure.observability.noop import NoOpSpanHandle

        _ = (name, attributes)
        return nullcontext(NoOpSpanHandle())

    def record_audit_request(self, **kwargs: Any) -> None:
        _ = kwargs

    def record_stage_duration(self, **kwargs: Any) -> None:
        _ = kwargs

    def record_http_error(self, **kwargs: Any) -> None:
        _ = kwargs

    def record_security_event(self, *, event_type: str, amount: int = 1) -> None:
        _ = amount
        self.security_events.append(event_type)

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        self.audit_events.append(event)

    def record_llm_usage(self, **kwargs: Any) -> None:
        _ = kwargs

    def capture_exception(self, exc: BaseException, *, context: Any = None) -> None:
        _ = (exc, context)

    def get_llm_callbacks(self) -> tuple[object, ...]:
        return ()

    def flush(self) -> None:
        pass

    def shutdown(self) -> None:
        pass


def test_validate_remote_auth_posture_and_build_remote_auth_settings() -> None:
    mcp_cfg = MCPSettings(_env_file=None, mcp_transport="streamable_http")  # type: ignore[call-arg]
    prod_cfg = SecuritySettings(_env_file=None, environment="production")  # type: ignore[call-arg]

    with pytest.raises(MCPBoundaryError):
        validate_remote_auth_posture(mcp_cfg, prod_cfg, None)

    oidc_cfg = OidcAuthSettings(
        _env_file=None,  # type: ignore[call-arg]
        oidc_enabled=True,
        oidc_issuer="https://idp.example.com",
        oidc_audience="https://mcp.example.com/mcp",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
        oidc_resource_server_url="https://mcp.example.com/mcp",
        oidc_required_scopes=["mcp:tools"],
    )
    auth_settings = build_remote_auth_settings(mcp_cfg, oidc_cfg)
    assert str(auth_settings.issuer_url).rstrip("/") == "https://idp.example.com"
    assert str(auth_settings.resource_server_url) == "https://mcp.example.com/mcp"
    assert auth_settings.required_scopes == ["mcp:tools"]
    assert auth_settings.validate_token_resource is True

    no_resource_oidc = OidcAuthSettings(
        _env_file=None,  # type: ignore[call-arg]
        oidc_enabled=True,
        oidc_issuer="https://idp.example.com",
        oidc_audience="clausecheck-api",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
    )
    fallback_auth = build_remote_auth_settings(mcp_cfg, no_resource_oidc)
    assert fallback_auth.validate_token_resource is False
    assert str(fallback_auth.resource_server_url).startswith("http://")


@pytest.mark.asyncio
async def test_streamable_http_per_tenant_and_preauth_rate_limits_and_tenant_binding() -> None:
    jwk, priv = _gen_rsa()
    now = int(time.time())
    verifier = OidcJwtVerifier(
        issuer="https://idp.example.com",
        audience="https://127.0.0.1:8001/mcp",
        static_jwks={"keys": [jwk]},
        resource_server_url="https://127.0.0.1:8001/mcp",
    )
    oidc_cfg = OidcAuthSettings(
        _env_file=None,  # type: ignore[call-arg]
        oidc_enabled=True,
        oidc_issuer="https://idp.example.com",
        oidc_audience="https://127.0.0.1:8001/mcp",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
        oidc_resource_server_url="https://127.0.0.1:8001/mcp",
    )
    telemetry = _RecordingTelemetry()
    mcp_cfg = MCPSettings(
        _env_file=None,  # type: ignore[call-arg]
        mcp_transport="streamable_http",
        mcp_default_tenant_id="default_should_not_be_used",
        mcp_rate_limit_requests=2,
        mcp_rate_limit_window_seconds=60,
        mcp_preauth_rate_limit_requests=2,
    )
    obs_cfg = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_hash_tenant_id=True,
        observability_hmac_key=SecretStr("hmac-test-key-" + "0" * 16),
    )
    deps = MCPServerDependencies(
        mcp_settings=mcp_cfg,
        observability_settings=obs_cfg,
        security_settings=SecuritySettings(_env_file=None, environment="production"),  # type: ignore[call-arg]
        telemetry=telemetry,  # type: ignore[arg-type]
        audit_engine=_StubAuditEngine(),
        embedding_provider=_StubEmbedder(),
        normative_repository=_StubRepo(),
    )

    app = create_streamable_http_app(deps, token_verifier=verifier, oidc_settings=oidc_cfg)
    assert any(m.cls is RemoteMCPRateLimitMiddleware for m in app.user_middleware), (
        "RemoteMCPRateLimitMiddleware must be wired into remote streamable_http app"
    )

    token_a = _sign(
        {
            "iss": "https://idp.example.com",
            "aud": "https://127.0.0.1:8001/mcp",
            "sub": "user-a",
            "tenant_id": "tenant_a",
            "exp": now + 300,
        },
        priv,
    )
    token_b = _sign(
        {
            "iss": "https://idp.example.com",
            "aud": "https://127.0.0.1:8001/mcp",
            "sub": "user-b",
            "tenant_id": "tenant_b",
            "exp": now + 300,
        },
        priv,
    )

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"},
        },
    }
    headers_base = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8001",
        ) as client:
            # Tenant A allowed twice, 3rd hits 429
            r1 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {token_a}"},
            )
            assert r1.status_code == 200
            assert "Strict-Transport-Security" in r1.headers

            r2 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {token_a}"},
            )
            assert r2.status_code == 200

            r3 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {token_a}"},
            )
            assert r3.status_code == 429
            assert "Retry-After" in r3.headers
            assert r3.json()["error"]["code"] == -32029

            # Tenant B has an independent quota bucket and still succeeds
            rb = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {token_b}"},
            )
            assert rb.status_code == 200

            # Pre-auth invalid tokens hit IP fallback rate limit after 2 requests -> 3rd is 429
            u1 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": "Bearer invalid-tok"},
            )
            assert u1.status_code == 401
            u2 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": "Bearer invalid-tok"},
            )
            assert u2.status_code == 401
            u3 = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": "Bearer invalid-tok"},
            )
            assert u3.status_code == 429

    rate_events = [ev for ev in telemetry.audit_events if ev.event_type == "security.rate_limited"]
    assert len(rate_events) >= 2
    assert all(ev.alert_priority == "P2" and ev.surface == "mcp" for ev in rate_events)
    assert all(ev.tenant_hash != "tenant_a" for ev in rate_events)


@pytest.mark.asyncio
async def test_stdio_transport_exempt_from_rate_limit_and_remote_tenant_claim_enforced() -> None:
    # Local stdio allows rapid sequential calls without rate limiting
    telemetry = _RecordingTelemetry()
    stdio_server = create_mcp_server(
        MCPServerDependencies(
            mcp_settings=MCPSettings(
                _env_file=None,  # type: ignore[call-arg]
                mcp_transport="stdio",
                mcp_default_tenant_id="acme_corp",
                mcp_rate_limit_requests=1,
            ),
            telemetry=telemetry,  # type: ignore[arg-type]
            audit_engine=_StubAuditEngine(),
            embedding_provider=_StubEmbedder(),
            normative_repository=_StubRepo(),
        )
    )
    for _ in range(5):
        res = await stdio_server.call_tool(
            "prefilter_repository_snapshot",
            {
                "inline_payload": {
                    "repository_name": "demo",
                    "files": [{"path": "a.py", "content": "x = 1\n"}],
                }
            },
        )
        assert res is not None
    assert not any(ev.event_type == "security.rate_limited" for ev in telemetry.audit_events)

    # Authenticated remote MCP tool binding via auth_context_var
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
    from mcp.server.auth.provider import AccessToken
    from mcp.server.mcpserver.exceptions import ToolError

    remote_server = create_mcp_server(
        MCPServerDependencies(
            mcp_settings=MCPSettings(
                _env_file=None,  # type: ignore[call-arg]
                mcp_transport="streamable_http",
                mcp_default_tenant_id="default_should_not_be_used",
            ),
            telemetry=telemetry,  # type: ignore[arg-type]
            audit_engine=_StubAuditEngine(),
            embedding_provider=_StubEmbedder(),
            normative_repository=_StubRepo(),
        )
    )
    tok = AccessToken(
        token="opaque-test",
        client_id="client-1",
        scopes=[],
        claims={"tenant_id": "tenant_a"},
    )
    token_ctx = auth_context_var.set(AuthenticatedUser(tok))
    try:
        # Omitted tenant_id binds strictly to token's tenant_a
        call_res = await remote_server.call_tool(
            "query_regulations",
            {"query": "AI governance obligations"},
        )
        ok_data = (
            call_res.structured_content
            if getattr(call_res, "structured_content", None) is not None
            else json.loads(call_res.content[0].text)  # type: ignore[union-attr]
        )
        assert ok_data["tenant_id"] == "tenant_a"

        # Mismatched tenant_id fails closed with P1 security.auth.tenant_mismatch
        with pytest.raises(ToolError):
            await remote_server.call_tool(
                "query_regulations",
                {"query": "AI governance obligations", "tenant_id": "tenant_b"},
            )
        assert any(
            ev.event_type == "security.auth.tenant_mismatch" and ev.alert_priority == "P1"
            for ev in telemetry.audit_events
        )
    finally:
        auth_context_var.reset(token_ctx)


@pytest.mark.asyncio
async def test_streamable_http_allows_logical_audience_when_resource_server_url_omitted() -> None:
    jwk, priv = _gen_rsa()
    now = int(time.time())
    verifier = OidcJwtVerifier(
        issuer="https://idp.example.com",
        audience="clausecheck-api",
        static_jwks={"keys": [jwk]},
        resource_server_url=None,
    )
    oidc_cfg = OidcAuthSettings(
        _env_file=None,  # type: ignore[call-arg]
        oidc_enabled=True,
        oidc_issuer="https://idp.example.com",
        oidc_audience="clausecheck-api",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
        oidc_resource_server_url=None,
    )
    mcp_cfg = MCPSettings(
        _env_file=None,  # type: ignore[call-arg]
        mcp_transport="streamable_http",
        mcp_host="127.0.0.1",
        mcp_port=8001,
        mcp_allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver"],
        mcp_rate_limit_requests=5,
        mcp_rate_limit_window_seconds=60,
    )
    telemetry = _RecordingTelemetry()
    app = create_streamable_http_app(
        MCPServerDependencies(
            mcp_settings=mcp_cfg,
            security_settings=SecuritySettings(_env_file=None, environment="production"),  # type: ignore[call-arg]
            observability_settings=ObservabilitySettings(_env_file=None),  # type: ignore[call-arg]
            oidc_settings=oidc_cfg,
            telemetry=telemetry,  # type: ignore[arg-type]
            audit_engine=_StubAuditEngine(),
            embedding_provider=_StubEmbedder(),
            normative_repository=_StubRepo(),
        ),
        token_verifier=verifier,
    )
    good_token = _sign(
        {
            "iss": "https://idp.example.com",
            "aud": "clausecheck-api",
            "sub": "svc-logical-aud",
            "tenant_id": "tenant_a",
            "exp": now + 300,
        },
        priv,
    )
    wrong_aud_token = _sign(
        {
            "iss": "https://idp.example.com",
            "aud": "other-api",
            "sub": "svc-wrong-aud",
            "tenant_id": "tenant_a",
            "exp": now + 300,
        },
        priv,
    )
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"},
        },
    }
    headers_base = {"Accept": "application/json, text/event-stream"}
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8001",
        ) as client:
            ok_resp = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {good_token}"},
            )
            assert ok_resp.status_code == 200

            bad_resp = await client.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {wrong_aud_token}"},
            )
            assert bad_resp.status_code == 401
