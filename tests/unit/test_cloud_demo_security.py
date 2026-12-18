"""Security, CORS, TLS, container, and Playground AppSec unit tests for Sprint 8."""

from __future__ import annotations

import ssl
import traceback
from collections.abc import Sequence
from datetime import date

import httpx
import pytest
from pydantic import SecretStr

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import AuditEngineError
from domain.ports.telemetry import TelemetrySurface
from infrastructure.config import SecuritySettings, validate_cors_origin
from infrastructure.entrypoints.api.app import create_app


class _StubAuditEngine:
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


def test_cors_origin_canonicalizes_https_and_ipv6_loopback() -> None:
    assert (
        validate_cors_origin(
            "  HTTPS://DanielFer092.GitHub.IO/  ",
            require_tls_for_non_loopback=True,
        )
        == "https://danielfer092.github.io"
    )
    assert (
        validate_cors_origin("http://[::1]:5500/", require_tls_for_non_loopback=True)
        == "http://[::1]:5500"
    )
    assert (
        validate_cors_origin("http://localhost:5173", require_tls_for_non_loopback=True)
        == "http://localhost:5173"
    )


@pytest.mark.parametrize(
    "bad_origin",
    [
        "",
        "   ",
        "*",
        "https://*",
        "https://*.github.io",
        "ftp://example.com",
        "https://user:pass@danielfer092.github.io",
        "https://danielfer092.github.io/playground",
        "https://danielfer092.github.io?foo=bar",
        "https://danielfer092.github.io#frag",
        "https://danielfer092.github.io\n",
        "https://[::1",
        "https://[::1]:badport",
    ],
)
def test_cors_origin_rejects_wildcards_paths_queries_credentials(bad_origin: str) -> None:
    with pytest.raises(AuditEngineError) as exc_info:
        validate_cors_origin(bad_origin, require_tls_for_non_loopback=False)
    assert exc_info.value.__cause__ is None


def test_cors_settings_rejects_non_loopback_http_in_production_but_allows_dev() -> None:
    with pytest.raises(AuditEngineError):
        SecuritySettings(
            environment="production",
            cors_allowed_origins=["http://demo.example.com"],
        )

    dev_settings = SecuritySettings(
        environment="development",
        cors_allowed_origins=["http://demo.example.com"],
    )
    assert dev_settings.cors_allowed_origins == ["http://demo.example.com"]


def test_cors_settings_parses_json_csv_and_empty_env_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_settings = SecuritySettings(_env_file=None)  # type: ignore[call-arg]
    assert default_settings.cors_allowed_origins == []

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "")
    empty_settings = SecuritySettings(_env_file=None)  # type: ignore[call-arg]
    assert empty_settings.cors_allowed_origins == []

    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        "https://danielfer092.github.io/, http://127.0.0.1:5500, https://danielfer092.github.io",
    )
    csv_settings = SecuritySettings(_env_file=None)  # type: ignore[call-arg]
    assert csv_settings.cors_allowed_origins == [
        "https://danielfer092.github.io",
        "http://127.0.0.1:5500",
    ]

    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        '["https://danielfer092.github.io/", "http://[::1]:5500"]',
    )
    json_settings = SecuritySettings(_env_file=None)  # type: ignore[call-arg]
    assert json_settings.cors_allowed_origins == [
        "https://danielfer092.github.io",
        "http://[::1]:5500",
    ]


@pytest.mark.asyncio
async def test_cors_disabled_by_default_in_fastapi() -> None:
    app = create_app(
        audit_engine=_StubAuditEngine(),
        security_settings=SecuritySettings(
            environment="production",
            api_keys_json=SecretStr('{"demo-local-key":"acme_corp"}'),
            cors_allowed_origins=[],
        ),
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.options(
            "/api/v1/audit",
            headers={
                "Origin": "https://danielfer092.github.io",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,X-API-Key",
            },
        )
        assert "access-control-allow-origin" not in resp.headers
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"


@pytest.mark.asyncio
async def test_cors_allowlist_and_outermost_security_headers() -> None:
    app = create_app(
        audit_engine=_StubAuditEngine(),
        security_settings=SecuritySettings(
            environment="production",
            api_keys_json=SecretStr('{"demo-local-key":"acme_corp"}'),
            cors_allowed_origins=["https://danielfer092.github.io"],
        ),
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        preflight = await client.options(
            "/api/v1/audit",
            headers={
                "Origin": "https://danielfer092.github.io",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,X-API-Key",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == (
            "https://danielfer092.github.io"
        )
        assert preflight.headers.get("access-control-allow-credentials") != "true"
        assert preflight.headers.get("x-content-type-options") == "nosniff"
        assert preflight.headers.get("x-frame-options") == "DENY"
        assert preflight.headers.get("cache-control") == "no-store"
        assert "strict-transport-security" in preflight.headers

        disallowed = await client.options(
            "/api/v1/audit",
            headers={
                "Origin": "https://attacker.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in disallowed.headers

        post_resp = await client.post(
            "/api/v1/audit",
            headers={
                "Origin": "https://danielfer092.github.io",
                "X-API-Key": "demo-local-key",
            },
            json={
                "tenant_id": "acme_corp",
                "audit_date": "2026-08-02",
                "inline_payload": {
                    "repository_name": "clean-repo",
                    "files": [
                        {
                            "path": "utils.py",
                            "content": "def add(a: int, b: int) -> int:\n    return a + b\n",
                        }
                    ],
                },
            },
        )
        assert post_resp.status_code == 200
        assert post_resp.headers.get("access-control-allow-origin") == (
            "https://danielfer092.github.io"
        )
        assert post_resp.headers.get("x-content-type-options") == "nosniff"


def test_neon_asyncpg_tls_normalization_strips_incompatible_query_params() -> None:
    from infrastructure.persistence.postgres.database import prepare_asyncpg_connection_config

    neon_url = (
        "postgresql+asyncpg://neon_user:super_secret_pw@ep-cool-pooler.eu-central-1.aws.neon.tech/"
        "neondb?sslmode=require&channel_binding=require"
    )
    clean_url, connect_args = prepare_asyncpg_connection_config(
        neon_url,
        environment="production",
    )
    assert "sslmode" not in clean_url.query
    assert "channel_binding" not in clean_url.query
    assert "ssl" not in clean_url.query
    ssl_ctx = connect_args.get("ssl")
    assert isinstance(ssl_ctx, ssl.SSLContext)
    assert ssl_ctx.verify_mode == ssl.CERT_REQUIRED
    assert ssl_ctx.check_hostname is True


@pytest.mark.parametrize(
    "query",
    [
        "sslmode=verify-ca",
        "sslmode=verify-full",
        "ssl=require",
        "ssl=true",
        "Channel_Binding=require&SSLMODE=require",
    ],
)
def test_asyncpg_tls_modes_enable_verified_ssl_context(query: str) -> None:
    from infrastructure.persistence.postgres.database import prepare_asyncpg_connection_config

    uri = f"postgresql+asyncpg://dbuser:secret@db.example.com:5432/appdb?{query}"
    clean_url, connect_args = prepare_asyncpg_connection_config(uri, environment="production")
    assert dict(clean_url.query) == {}
    assert isinstance(connect_args.get("ssl"), ssl.SSLContext)


@pytest.mark.parametrize(
    "query",
    [
        "sslmode=disable",
        "sslmode=allow",
        "sslmode=prefer",
        "ssl=false",
        "ssl=disable",
        "sslmode=bogus",
        "sslmode=disable&sslmode=require",
        "sslmode=disable&SSLMODE=require",
        "sslmode=bogus&SSLMODE=require",
        "ssl=false&SSL=true",
    ],
)
def test_asyncpg_tls_rejects_downgrade_or_unknown_mode_without_leaking_secret(query: str) -> None:
    from infrastructure.persistence.postgres.database import prepare_asyncpg_connection_config

    secret_pw = "ultra_secret_db_pw_999"
    uri = f"postgresql+asyncpg://dbuser:{secret_pw}@db.example.com:5432/appdb?{query}"
    with pytest.raises(AuditEngineError) as exc_info:
        prepare_asyncpg_connection_config(uri, environment="production")
    assert secret_pw not in str(exc_info.value)
    assert secret_pw not in "".join(traceback.format_exception(exc_info.value))


def test_asyncpg_tls_malformed_url_redacts_credentials_and_allows_loopback() -> None:
    from infrastructure.persistence.postgres.database import (
        DatabaseManager,
        prepare_asyncpg_connection_config,
    )

    secret_pw = "malformed_secret_pw_123"
    with pytest.raises(AuditEngineError) as exc_info:
        prepare_asyncpg_connection_config(
            f"not a valid ://dbuser:{secret_pw}@url",
            environment="production",
        )
    assert exc_info.value.__cause__ is None
    assert secret_pw not in str(exc_info.value)
    assert secret_pw not in "".join(traceback.format_exception(exc_info.value))

    clean_local, local_args = prepare_asyncpg_connection_config(
        "postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db?sslmode=disable",
        environment="production",
    )
    assert clean_local.host == "localhost"
    assert local_args == {}

    manager = DatabaseManager(
        "postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db",
        environment="production",
    )
    assert manager.engine is not None


def test_init_db_sql_handles_insufficient_privilege_for_managed_postgres() -> None:
    from pathlib import Path

    from infrastructure.persistence.postgres.database import _split_sql_statements

    repo_root = Path(__file__).resolve().parents[2]
    sql_text = (repo_root / "scripts" / "init-db.sql").read_text(encoding="utf-8")
    statements = _split_sql_statements(sql_text)
    assert len(statements) >= 6

    pgaudit_blocks = [
        stmt for stmt in statements if "CREATE EXTENSION IF NOT EXISTS pgaudit" in stmt
    ]
    assert len(pgaudit_blocks) == 1
    pgaudit_block = pgaudit_blocks[0]
    assert "undefined_file" in pgaudit_block
    assert "feature_not_supported" in pgaudit_block
    assert "insufficient_privilege" in pgaudit_block

    role_blocks = [
        stmt
        for stmt in statements
        if "clausecheck_ingest" in stmt and "clausecheck_audit_ro" in stmt
    ]
    assert len(role_blocks) == 1
    role_block = role_blocks[0]
    assert "CREATE ROLE clausecheck_ingest NOLOGIN" in role_block
    assert "CREATE ROLE clausecheck_audit_ro NOLOGIN" in role_block
    assert "REVOKE ALL ON TABLE normative_chunks FROM PUBLIC" in role_block
    assert "GRANT SELECT, INSERT, UPDATE ON TABLE normative_chunks TO clausecheck_ingest" in (
        role_block
    )
    assert "GRANT SELECT ON TABLE normative_chunks TO clausecheck_audit_ro" in role_block
    assert "WHEN insufficient_privilege THEN" in role_block
    assert "RAISE NOTICE" in role_block


def test_dockerfile_hardening_and_dynamic_port() -> None:
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "AS builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert "USER clausecheck" in dockerfile
    assert "--uid 10001" in dockerfile
    assert "ENVIRONMENT=production" in dockerfile
    assert "uv sync --frozen --no-dev" in dockerfile
    assert "exec uvicorn infrastructure.entrypoints.api.app:create_app" in dockerfile
    assert '--port \\"${PORT:-8000}\\"' in dockerfile
    healthcheck_section = dockerfile.split("HEALTHCHECK", maxsplit=1)[1].split("CMD [", maxsplit=2)[
        1
    ]
    assert "os.environ.get('PORT') or '8000'" in healthcheck_section
    assert "1 <= port <= 65535" in healthcheck_section
    assert '"sh"' not in healthcheck_section


def test_playground_static_appsec_csp_and_sinks() -> None:
    import re
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    playground_dir = repo_root / "playground"
    index_path = playground_dir / "index.html"
    styles_path = playground_dir / "styles.css"
    app_js_path = playground_dir / "app.js"

    assert index_path.is_file()
    assert styles_path.is_file()
    assert app_js_path.is_file()

    html = index_path.read_text(encoding="utf-8")
    lowered_html = html.lower()
    assert 'http-equiv="content-security-policy"' in lowered_html
    assert "default-src 'none'" in lowered_html
    assert "script-src 'self'" in lowered_html
    assert "style-src 'self'" in lowered_html
    assert "object-src 'none'" in lowered_html
    assert "base-uri 'self'" in lowered_html
    assert "form-action 'none'" in lowered_html
    assert "'unsafe-inline'" not in lowered_html
    assert "'unsafe-eval'" not in lowered_html
    assert not re.search(r"<(script|link)\b[^>]+https?://", html, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
    assert 'type="password"' in html

    # Confirm script tags have no inline executable content.
    script_bodies = re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.I)
    assert len(script_bodies) == 1
    assert script_bodies[0].strip() == ""

    js = app_js_path.read_text(encoding="utf-8")
    forbidden_patterns = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "AIza",
        "sk-",
        "gsk_",
    )
    for token in forbidden_patterns:
        assert token not in js
    assert "document.createElement" in js
    assert "textContent" in js
    assert "replaceChildren" in js
    assert "function formatErrorDetail(detail, status)" in js
    assert "Array.isArray(detail)" in js
    assert "formatErrorDetail(" in js
    assert "String(parsed.detail)" not in js


def test_playground_presets_conform_to_audit_http_request() -> None:
    import json
    from pathlib import Path

    from infrastructure.entrypoints.api.schemas import AuditHttpRequest

    repo_root = Path(__file__).resolve().parents[2]
    js = (repo_root / "playground" / "app.js").read_text(encoding="utf-8")
    start_marker = "/* PRESETS_START */"
    end_marker = "/* PRESETS_END */"
    assert start_marker in js and end_marker in js
    raw_json = js.split(start_marker, maxsplit=1)[1].split(end_marker, maxsplit=1)[0].strip()
    presets = json.loads(raw_json)
    assert isinstance(presets, dict)
    assert len(presets) >= 3
    for preset_id, preset in presets.items():
        assert isinstance(preset_id, str)
        assert isinstance(preset.get("label"), str) and preset["label"]
        model = AuditHttpRequest.model_validate(preset["payload"])
        assert model.inline_payload is not None
