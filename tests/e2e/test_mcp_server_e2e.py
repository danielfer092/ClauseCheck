"""On-demand E2E tests for ClauseCheck MCPServer over real uv run stdio subprocess."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import date
from pathlib import Path
from uuid import uuid4

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from sqlalchemy import text

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from infrastructure.config import EmbeddingSettings, PersistenceSettings
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _assert_no_secrets_leaked(payload_text: str, *secrets: str) -> None:
    for secret in secrets:
        if secret:
            assert secret not in payload_text


def _build_mcp_subprocess_env(allowed_root: Path, fake_api_secret: str) -> dict[str, str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    src_dir = str(PROJECT_ROOT / "src")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
    env["MCP_TRANSPORT"] = "stdio"
    env["MCP_ALLOWED_ROOT"] = str(allowed_root)
    env["MCP_ALLOW_LOCAL_ARTIFACT_WRITES"] = "false"
    # Deliberately set stdout here to verify enforce_stdio_stderr_isolation forces stderr
    env["SECURITY_AUDIT_STREAM"] = "stdout"
    env["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""
    env["SENTRY_DSN"] = ""
    env["OBSERVABILITY_LLM_BACKEND"] = "none"
    env["OBSERVABILITY_METRICS_ENABLED"] = "false"
    env["LLM_PROVIDER"] = "ollama"
    env["OLLAMA_BASE_URL"] = "http://localhost:11434"
    env["GOOGLE_API_KEY"] = fake_api_secret
    return env


@pytest.mark.e2e
async def test_mcp_stdio_subprocess_snapshot_boundaries_and_stdout_purity(
    tmp_path: Path,
) -> None:
    """Real uv run MCP stdio server preserves stdout framing and enforces workspace boundaries."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside_forbidden"
    outside.mkdir()

    clean_repo = workspace / "clean_service"
    clean_repo.mkdir()
    (clean_repo / "math_utils.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (clean_repo / "README.md").write_text("# Clean Math Service\n", encoding="utf-8")

    ai_repo = workspace / "ai_service"
    ai_repo.mkdir()
    (ai_repo / "app.py").write_text("import openai\n", encoding="utf-8")

    fake_env_secret = "mcp_env_secret_" + ("0" * 16)
    fake_api_secret = "AIza" + ("0" * 16)
    (clean_repo / ".env").write_text(f"APP_SECRET={fake_env_secret}\n", encoding="utf-8")

    stderr_log = tmp_path / "mcp_stderr.log"
    server_params = StdioServerParameters(
        command="uv",
        args=["run", "python", "-m", "infrastructure.entrypoints.mcp.server"],
        env=_build_mcp_subprocess_env(workspace, fake_api_secret),
        cwd=PROJECT_ROOT,
    )

    with stderr_log.open("w+", encoding="utf-8") as err_file:
        async with (
            stdio_client(server_params, errlog=err_file) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            tools_result = await session.list_tools()
            assert {t.name for t in tools_result.tools} == {
                "audit_repository_snapshot",
                "prefilter_repository_snapshot",
                "query_regulations",
                "generate_compliance_artifacts",
            }

            prefilter_res = await session.call_tool(
                "prefilter_repository_snapshot",
                {"repository_path": "ai_service", "approved_providers": ["gemini"]},
            )
            assert prefilter_res.is_error is False
            assert prefilter_res.structured_content is not None
            assert prefilter_res.structured_content["requires_llm_audit"] is True

            audit_res = await session.call_tool(
                "audit_repository_snapshot",
                {
                    "tenant_id": "acme_corp",
                    "repository_path": "clean_service",
                    "audit_date": "2026-08-02",
                    "include_sarif": True,
                    "include_model_card": True,
                    "include_transparency_notice": True,
                },
            )
            assert audit_res.is_error is False
            audit_data = audit_res.structured_content
            assert audit_data is not None
            assert audit_data["short_circuited"] is True
            assert audit_data["artifacts"]["sarif_report"]["version"] == "2.1.0"

            gen_res = await session.call_tool(
                "generate_compliance_artifacts",
                {
                    "audit_report": audit_data["audit_report"],
                    "include_sarif": True,
                    "include_pr_summary": True,
                },
            )
            assert gen_res.is_error is False
            assert gen_res.structured_content is not None
            assert gen_res.structured_content["pr_summary_markdown"].startswith(
                "<!-- clausecheck-compliance-summary -->"
            )

            # Out-of-root traversal must fail closed and emit security.mcp.path_denied to stderr
            denied_res = await session.call_tool(
                "audit_repository_snapshot",
                {"tenant_id": "acme_corp", "repository_path": str(outside)},
            )
            assert denied_res.is_error is True

            # Invalid tenant_id must fail closed
            bad_tenant_res = await session.call_tool(
                "query_regulations",
                {"tenant_id": "../evil", "query": "EU AI Act"},
            )
            assert bad_tenant_res.is_error is True

            _assert_no_secrets_leaked(
                json.dumps(audit_data),
                fake_env_secret,
                fake_api_secret,
            )

    stderr_text = stderr_log.read_text(encoding="utf-8")
    _assert_no_secrets_leaked(stderr_text, fake_env_secret, fake_api_secret)
    assert "security.mcp.path_denied" in stderr_text


@pytest.mark.e2e
async def test_mcp_stdio_query_regulations_multi_tenant_postgres_e2e(tmp_path: Path) -> None:
    """Real uv run MCP server enforces PostgreSQL multi-tenant isolation on query_regulations."""
    persistence = PersistenceSettings()
    db_manager = DatabaseManager(persistence.database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for MCP E2E test.")

    await db_manager.init_schema()
    async with db_manager.engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE normative_chunks"))

    fake_mcp_db_secret = "mcp_db_secret_" + ("0" * 16)
    emb_settings = EmbeddingSettings()
    configured_api_key = (
        emb_settings.google_api_key.get_secret_value().strip()
        if emb_settings.google_api_key is not None
        else ""
    )
    try:
        repo = PostgresNormativeRepository(db_manager.session_factory)
        digest = hashlib.sha256(b"EU AI Act Art. 50 transparency").digest()
        vec = [(digest[i % len(digest)] + 1) / 256.0 for i in range(EMBEDDING_DIMENSION)]
        await repo.upsert_chunks(
            [
                NormativeChunk(
                    id=uuid4(),
                    tenant_id=GLOBAL_TENANT_ID,
                    source_type=SourceType.PUBLIC_LAW,
                    hierarchy_level=HierarchyLevel.EU_REGULATION,
                    norm_name="EU AI Act 2024/1689",
                    article_ref="Art. 50(1)",
                    valid_from=date(2024, 8, 1),
                    content="Public transparency rule for interactive AI systems.",
                    embedding=vec,
                ),
                NormativeChunk(
                    id=uuid4(),
                    tenant_id="acme_corp",
                    source_type=SourceType.INTERNAL_POLICY,
                    hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
                    norm_name="ACME Policy",
                    article_ref="POL-ACME-1",
                    valid_from=date(2025, 1, 1),
                    content="ACME internal transparency standard.",
                    embedding=vec,
                ),
                NormativeChunk(
                    id=uuid4(),
                    tenant_id="other_corp",
                    source_type=SourceType.INTERNAL_POLICY,
                    hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
                    norm_name="Other Policy",
                    article_ref="POL-OTHER-9",
                    valid_from=date(2025, 1, 1),
                    content="OTHER_CORP secret policy.",
                    embedding=vec,
                ),
            ]
        )

        stderr_log = tmp_path / "mcp_db_stderr.log"
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        src_dir = str(PROJECT_ROOT / "src")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
        env["MCP_TRANSPORT"] = "stdio"
        env["MCP_ALLOWED_ROOT"] = str(tmp_path)
        env["MCP_ALLOW_LOCAL_ARTIFACT_WRITES"] = "false"
        env["SECURITY_AUDIT_STREAM"] = "stdout"
        env["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""
        env["SENTRY_DSN"] = ""
        env["OBSERVABILITY_LLM_BACKEND"] = "none"
        env["OBSERVABILITY_METRICS_ENABLED"] = "false"
        env["DATABASE_URL"] = persistence.database_url
        env["FAKE_MCP_DB_SECRET"] = fake_mcp_db_secret

        server_params = StdioServerParameters(
            command="uv",
            args=["run", "python", "-m", "infrastructure.entrypoints.mcp.server"],
            env=env,
            cwd=PROJECT_ROOT,
        )

        with stderr_log.open("w+", encoding="utf-8") as err_file:
            async with (
                stdio_client(server_params, errlog=err_file) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                # Verify invalid tenant fails closed over real stdio JSON-RPC
                bad_res = await session.call_tool(
                    "query_regulations",
                    {"tenant_id": "bad tenant!", "query": "Art. 50"},
                )
                assert bad_res.is_error is True

                # Querying live embeddings may skip if Ollama/Gemini is not running locally
                res = await session.call_tool(
                    "query_regulations",
                    {
                        "tenant_id": "acme_corp",
                        "query": "EU AI Act Art. 50 transparency",
                        "as_of_date": "2026-08-02",
                    },
                )
                if res.is_error:
                    err_text = str(res.content)
                    if (
                        "Embedding" in err_text
                        or "Ollama" in err_text
                        or "connect" in err_text.lower()
                    ):
                        pytest.skip(f"Embedding provider unavailable for MCP DB E2E: {err_text}")
                assert res.is_error is False
                assert res.structured_content is not None
                refs = {item["article_ref"] for item in res.structured_content["items"]}
                assert "POL-OTHER-9" not in refs
                assert "POL-ACME-1" in refs or "Art. 50(1)" in refs
                _assert_no_secrets_leaked(
                    json.dumps(res.structured_content),
                    fake_mcp_db_secret,
                    configured_api_key,
                    persistence.database_url,
                )
        _assert_no_secrets_leaked(
            stderr_log.read_text(encoding="utf-8"),
            fake_mcp_db_secret,
            configured_api_key,
            persistence.database_url,
        )
    finally:
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
