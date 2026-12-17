"""End-to-end tests for Cloud OAuth2/OIDC JWT/JWKS auth and remote MCP rate limiting."""

from __future__ import annotations

import io
import json
import threading
import time
from collections.abc import Sequence
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from domain.ports.telemetry import TelemetrySurface
from infrastructure.config import (
    MCPSettings,
    ObservabilitySettings,
    OidcAuthSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.api.app import create_app
from infrastructure.entrypoints.mcp.server import (
    MCPServerDependencies,
    create_mcp_server,
    create_streamable_http_app,
)
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner


def _start_ephemeral_jwks_server(jwks_payload: dict[str, Any]) -> tuple[ThreadingHTTPServer, int]:
    body_bytes = json.dumps(jwks_payload).encode("utf-8")

    class _JwksHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/jwks.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _JwksHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_port)


class _E2EStubAuditEngine:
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


class _E2EStubEmbedder:
    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [[0.01] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        _ = text
        return [0.01] * EMBEDDING_DIMENSION


class _E2EStubRepo:
    async def hybrid_search(self, **kwargs: Any) -> list[NormativeChunk]:
        tenant_id = str(kwargs["tenant_id"])
        return [
            NormativeChunk(
                tenant_id=tenant_id,
                source_type=SourceType.INTERNAL_POLICY,
                hierarchy_level=4,
                norm_name="Tenant Policy",
                article_ref="POL-01",
                valid_from=date(2025, 1, 1),
                content="Approved internal rule.",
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


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_cloud_oidc_fastapi_and_remote_mcp_streamable_http_e2e() -> None:
    """Exercise real HTTP JWKS verification, tenant binding, HSTS, and 429 rate limiting."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk_dict["kid"] = "e2e-rsa-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"

    jwks_server, port = _start_ephemeral_jwks_server({"keys": [jwk_dict]})
    audit_stream = io.StringIO()
    hmac_key = SecretStr("e2e-hmac-key-" + "0" * 16)
    obs_settings = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_hash_tenant_id=True,
        observability_hmac_key=hmac_key,
    )
    telemetry = build_telemetry_adapter(
        obs_settings,
        environment="production",
        audit_stream=audit_stream,
    )

    try:
        issuer = f"http://127.0.0.1:{port}"
        jwks_uri = f"{issuer}/.well-known/jwks.json"
        audience = "http://127.0.0.1:8001/mcp"
        oidc_cfg = OidcAuthSettings(
            _env_file=None,  # type: ignore[call-arg]
            oidc_enabled=True,
            oidc_issuer=issuer,
            oidc_audience=audience,
            oidc_jwks_uri=jwks_uri,
            oidc_resource_server_url=audience,
        )
        sec_cfg = SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            enable_hsts=True,
        )

        now = int(time.time())
        token_a = jwt.encode(
            {
                "iss": issuer,
                "aud": audience,
                "sub": "svc-tenant-a",
                "tenant_id": "tenant_a",
                "exp": now + 300,
            },
            priv,
            algorithm="RS256",
            headers={"kid": "e2e-rsa-1"},
        )
        expired_tok = jwt.encode(
            {
                "iss": issuer,
                "aud": audience,
                "sub": "svc-tenant-a",
                "tenant_id": "tenant_a",
                "exp": now - 120,
            },
            priv,
            algorithm="RS256",
            headers={"kid": "e2e-rsa-1"},
        )
        wrong_iss_tok = jwt.encode(
            {
                "iss": "https://rogue.example.com",
                "aud": audience,
                "sub": "svc-tenant-a",
                "tenant_id": "tenant_a",
                "exp": now + 300,
            },
            priv,
            algorithm="RS256",
            headers={"kid": "e2e-rsa-1"},
        )
        alg_none_tok = jwt.encode(
            {
                "iss": issuer,
                "aud": audience,
                "sub": "svc-tenant-a",
                "tenant_id": "tenant_a",
                "exp": now + 300,
            },
            None,
            algorithm="none",
        )
        token_b = jwt.encode(
            {
                "iss": issuer,
                "aud": audience,
                "sub": "svc-tenant-b",
                "tenant_id": "tenant_b",
                "exp": now + 300,
            },
            priv,
            algorithm="RS256",
            headers={"kid": "e2e-rsa-1"},
        )

        # 1. FastAPI OIDC Bearer E2E
        fastapi_app = create_app(
            audit_engine=_E2EStubAuditEngine(),
            inline_scanner=InMemoryArtifactScanner(),
            security_settings=sec_cfg,
            observability_settings=obs_settings,
            oidc_settings=oidc_cfg,
            telemetry=telemetry,
        )
        api_body = {
            "tenant_id": "tenant_a",
            "audit_date": "2026-08-02",
            "prefilter_assessment": {
                "repository_root_name": "e2e-repo",
                "scanned_python_files": 1,
                "requires_llm_audit": False,
                "needs_human_review": False,
            },
        }
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=fastapi_app),
            base_url="https://127.0.0.1",
        ) as api_client:
            ok_api = await api_client.post(
                "/api/v1/audit",
                json=api_body,
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert ok_api.status_code == 200
            assert "Strict-Transport-Security" in ok_api.headers

            for bad_tok in (expired_tok, wrong_iss_tok, alg_none_tok, "tampered.jwt.val"):
                bad_res = await api_client.post(
                    "/api/v1/audit",
                    json=api_body,
                    headers={"Authorization": f"Bearer {bad_tok}"},
                )
                assert bad_res.status_code == 401
                assert bad_tok not in bad_res.text

            mismatch = await api_client.post(
                "/api/v1/audit",
                json={**api_body, "tenant_id": "tenant_b"},
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert mismatch.status_code == 403

        # 2. Remote MCP streamable_http OIDC + Rate Limiting + Zero-Filesystem E2E
        mcp_cfg = MCPSettings(
            _env_file=None,  # type: ignore[call-arg]
            mcp_transport="streamable_http",
            mcp_rate_limit_requests=3,
            mcp_rate_limit_window_seconds=60,
            mcp_preauth_rate_limit_requests=2,
        )
        mcp_app = create_streamable_http_app(
            MCPServerDependencies(
                mcp_settings=mcp_cfg,
                observability_settings=obs_settings,
                security_settings=sec_cfg,
                oidc_settings=oidc_cfg,
                telemetry=telemetry,
                audit_engine=_E2EStubAuditEngine(),
                embedding_provider=_E2EStubEmbedder(),
                normative_repository=_E2EStubRepo(),
            ),
            oidc_settings=oidc_cfg,
        )
        mcp_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "e2e-client", "version": "1.0"},
            },
        }
        remote_path_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "audit_repository_snapshot",
                "arguments": {"repository_path": "/etc"},
            },
        }
        cross_tenant_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "query_regulations",
                "arguments": {"query": "AI compliance", "tenant_id": "tenant_b"},
            },
        }

        async with mcp_app.router.lifespan_context(mcp_app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=mcp_app),
                base_url="http://127.0.0.1:8001",
            ) as mcp_client:
                r1 = await mcp_client.post(
                    "/mcp",
                    json=init_req,
                    headers={**mcp_headers, "Authorization": f"Bearer {token_a}"},
                )
                assert r1.status_code == 200
                assert "Strict-Transport-Security" in r1.headers

                r2 = await mcp_client.post(
                    "/mcp",
                    json=remote_path_req,
                    headers={**mcp_headers, "Authorization": f"Bearer {token_a}"},
                )
                assert r2.status_code == 200
                assert "forbidden" in r2.text.lower()

                r3 = await mcp_client.post(
                    "/mcp",
                    json=cross_tenant_req,
                    headers={**mcp_headers, "Authorization": f"Bearer {token_a}"},
                )
                assert r3.status_code == 200
                assert "not authorized" in r3.text.lower() or "error" in r3.text.lower()

                # 4th call for tenant_a exceeds quota=3 -> 429
                r4 = await mcp_client.post(
                    "/mcp",
                    json=init_req,
                    headers={**mcp_headers, "Authorization": f"Bearer {token_a}"},
                )
                assert r4.status_code == 429
                assert r4.json()["error"]["code"] == -32029

                # tenant_b remains unaffected
                rb = await mcp_client.post(
                    "/mcp",
                    json=init_req,
                    headers={**mcp_headers, "Authorization": f"Bearer {token_b}"},
                )
                assert rb.status_code == 200

                # Pre-auth invalid tokens hit IP rate limit after 2 calls
                for expected_status in (401, 401, 429):
                    u = await mcp_client.post(
                        "/mcp",
                        json=init_req,
                        headers={**mcp_headers, "Authorization": f"Bearer {expired_tok}"},
                    )
                    assert u.status_code == expected_status

        # 3. Local stdio remains exempt from rate limiting
        stdio_srv = create_mcp_server(
            MCPServerDependencies(
                mcp_settings=MCPSettings(
                    _env_file=None,  # type: ignore[call-arg]
                    mcp_transport="stdio",
                    mcp_rate_limit_requests=1,
                ),
                telemetry=telemetry,
                audit_engine=_E2EStubAuditEngine(),
                embedding_provider=_E2EStubEmbedder(),
                normative_repository=_E2EStubRepo(),
            )
        )
        for _ in range(3):
            res = await stdio_srv.call_tool(
                "prefilter_repository_snapshot",
                {
                    "inline_payload": {
                        "repository_name": "stdio-e2e",
                        "files": [{"path": "app.py", "content": "x = 1\n"}],
                    }
                },
            )
            assert res is not None

        audit_text = audit_stream.getvalue()
        assert token_a not in audit_text
        assert token_b not in audit_text
        assert "security.auth.tenant_mismatch" in audit_text
        assert "security.mcp.remote_path_forbidden" in audit_text
        assert "security.rate_limited" in audit_text
        assert '"alert_priority":"P1"' in audit_text
        assert '"alert_priority":"P2"' in audit_text
    finally:
        telemetry.shutdown()
        jwks_server.shutdown()
        jwks_server.server_close()
