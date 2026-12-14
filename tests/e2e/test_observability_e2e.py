"""On-demand E2E tests for Sprint 4 privacy-preserving observability across CLI and FastAPI."""

from __future__ import annotations

import io
import json
import os
import subprocess
from collections.abc import Sequence
from datetime import date
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text

from domain.entities.audit import (
    AuditLLMOutput,
    AuditReport,
    GroundingStatus,
    GuardrailedPromptPayload,
)
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.entities.prefilter import PrefilterSignal
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.config import (
    AuditEngineSettings,
    ObservabilitySettings,
    PersistenceSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.api.app import create_app
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _assert_no_secrets_leaked(payload_text: str, *secrets: str) -> None:
    for secret in secrets:
        if secret:
            assert secret not in payload_text


@pytest.mark.e2e
def test_observability_cli_subprocesses_mode0_e2e(tmp_path: Path) -> None:
    """Real uv run CLI subprocesses keep stdout pure JSON and emit zero secrets in Mode 0."""
    repo = tmp_path / "clean_obs_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ping() -> str:\n    return 'pong'\n", encoding="utf-8")
    (repo / "README.md").write_text("# Clean Service\nNo AI models used.\n", encoding="utf-8")
    fake_env_secret = "cli_secret_" + ("0" * 16)
    (repo / ".env").write_text(f"APP_API_KEY={fake_env_secret}\n", encoding="utf-8")

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    src_dir = str(PROJECT_ROOT / "src")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
    env["LLM_PROVIDER"] = "ollama"
    env["OLLAMA_BASE_URL"] = "http://localhost:11434"
    env["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""
    env["SENTRY_DSN"] = ""
    env["OBSERVABILITY_LLM_BACKEND"] = "none"
    env["SECURITY_AUDIT_STREAM"] = "stderr"

    audit_proc = subprocess.run(
        [
            "uv",
            "run",
            "python",
            "-m",
            "infrastructure.entrypoints.cli.audit",
            "--tenant-id",
            "acme_corp",
            "--repo",
            str(repo),
            "--audit-date",
            "2026-08-02",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert audit_proc.returncode == 0, f"CLI audit failed: {audit_proc.stderr}"
    report = AuditReport.model_validate_json(audit_proc.stdout)
    assert report.short_circuited is True
    assert report.grounding_status == GroundingStatus.SHORT_CIRCUITED
    _assert_no_secrets_leaked(
        audit_proc.stdout + audit_proc.stderr,
        fake_env_secret,
        "APP_API_KEY",
    )

    bad_policy = tmp_path / "policy.yaml"
    bad_policy.write_text(
        """
norm_name: "ACME Policy"
source_type: "internal_policy"
hierarchy_level: 4
default_valid_from: "2026-01-01"
clauses:
  - article_ref: "POL-1"
    section_path: "Sec 1"
    content: "Confidential rule."
""".strip(),
        encoding="utf-8",
    )
    ingest_proc = subprocess.run(
        [
            "uv",
            "run",
            "python",
            "-m",
            "infrastructure.entrypoints.cli.ingest",
            "--source",
            str(bad_policy),
            "--tenant-id",
            "global",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert ingest_proc.returncode == 1
    assert ingest_proc.stdout.strip() == ""
    _assert_no_secrets_leaked(ingest_proc.stderr, fake_env_secret)


@pytest.mark.e2e
async def test_observability_fastapi_postgres_and_metrics_e2e() -> None:
    """Live FastAPI + PostgreSQL + unreachable OTLP fails open while enforcing auth/metrics."""
    persistence_settings = PersistenceSettings()
    db_manager = DatabaseManager(persistence_settings.database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for observability E2E test.")

    fake_api_key = "e2e_api_" + ("0" * 16)
    fake_hmac_key = "e2e_hmac_" + ("0" * 32)
    fake_metrics_token = "e2e_metrics_" + ("0" * 24)
    audit_stream = io.StringIO()

    class _NoCallEmbedder:
        async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
            return [[0.1] * EMBEDDING_DIMENSION for _ in texts]

        async def embed_query(self, text: str) -> list[float]:
            _ = text
            return [0.1] * EMBEDDING_DIMENSION

    class _NoCallLLM:
        async def audit_compliance(
            self,
            *,
            tenant_id: str,
            audit_date: date,
            signals: Sequence[PrefilterSignal],
            candidate_regulatory_tags: Sequence[str],
            retrieved_chunks: Sequence[NormativeChunk],
            guardrailed_payload: GuardrailedPromptPayload,
            correction_feedback: Sequence[str] = (),
        ) -> AuditLLMOutput:
            _ = (
                tenant_id,
                audit_date,
                signals,
                candidate_regulatory_tags,
                retrieved_chunks,
                guardrailed_payload,
                correction_feedback,
            )
            return AuditLLMOutput()

    obs_settings = ObservabilitySettings(
        _env_file=None,  # type: ignore[call-arg]
        observability_hash_tenant_id=True,
        observability_hmac_key=SecretStr(fake_hmac_key),
        otel_exporter_otlp_endpoint="http://127.0.0.1:59999",
        otel_export_timeout_seconds=0.3,
        observability_metrics_enabled=True,
        observability_metrics_token=SecretStr(fake_metrics_token),
        observability_llm_backend="none",
        security_audit_stream="stderr",
    )
    telemetry = build_telemetry_adapter(
        obs_settings,
        environment="production",
        audit_stream=audit_stream,
    )

    try:
        await db_manager.init_schema()
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))

        repo = PostgresNormativeRepository(db_manager.session_factory)
        seeded = NormativeChunk(
            tenant_id="acme_corp",
            source_type=SourceType.INTERNAL_POLICY,
            hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
            norm_name="ACME Governance",
            article_ref="POL-E2E-1",
            valid_from=date(2025, 1, 1),
            content="CONFIDENTIAL E2E INTERNAL POLICY TEXT",
            embedding=[0.1] * EMBEDDING_DIMENSION,
        )
        await repo.upsert_chunks([seeded])

        engine_settings = AuditEngineSettings()
        engine = LangGraphAuditEngine(
            embedding_provider=_NoCallEmbedder(),
            normative_repository=repo,
            auditor_llm=_NoCallLLM(),
            max_queries=engine_settings.audit_max_queries,
            hybrid_search_limit=engine_settings.audit_hybrid_search_limit,
            max_retrieved_chunks=engine_settings.audit_max_retrieved_chunks,
            max_cross_ref_hops=engine_settings.audit_max_cross_ref_hops,
            max_citation_retries=engine_settings.audit_max_citation_retries,
            telemetry=telemetry,
        )
        app = create_app(
            audit_engine=engine,
            inline_scanner=InMemoryArtifactScanner(),
            security_settings=SecuritySettings(
                _env_file=None,  # type: ignore[call-arg]
                environment="production",
                api_keys_json=SecretStr(json.dumps({fake_api_key: "acme_corp"})),
            ),
            observability_settings=obs_settings,
            telemetry=telemetry,
        )

        clean_body = {
            "tenant_id": "acme_corp",
            "audit_date": "2026-08-02",
            "inline_payload": {
                "repository_name": "clean-e2e",
                "files": [{"path": "app.py", "content": "def ok():\n    return 1\n"}],
            },
        }
        wrong_tenant_body = dict(clean_body, tenant_id="other_tenant")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            unauth = await client.post("/api/v1/audit", json=clean_body)
            assert unauth.status_code == 401

            bola = await client.post(
                "/api/v1/audit",
                headers={"X-API-Key": fake_api_key},
                json=wrong_tenant_body,
            )
            assert bola.status_code == 403

            # Must complete fail-open despite unreachable OTLP endpoint on 127.0.0.1:59999
            ok = await client.post(
                "/api/v1/audit",
                headers={"X-API-Key": fake_api_key},
                json=clean_body,
            )
            assert ok.status_code == 200
            assert ok.json()["grounding_status"] == "SHORT_CIRCUITED"

            metrics_unauth = await client.get("/metrics")
            assert metrics_unauth.status_code == 401

            metrics_ok = await client.get(
                "/metrics",
                headers={"Authorization": f"Bearer {fake_metrics_token}"},
            )
            assert metrics_ok.status_code == 200
            assert "clausecheck_audit_requests_total" in metrics_ok.text
            assert "clausecheck_security_events_total" in metrics_ok.text
            assert "tenant_id=" not in metrics_ok.text

        audit_text = audit_stream.getvalue()
        assert "security.auth.failed" in audit_text
        assert "security.auth.tenant_mismatch" in audit_text
        combined = ok.text + metrics_ok.text + audit_text
        _assert_no_secrets_leaked(
            combined,
            fake_api_key,
            fake_hmac_key,
            fake_metrics_token,
            persistence_settings.database_url,
            "CONFIDENTIAL E2E INTERNAL POLICY TEXT",
        )
    finally:
        telemetry.flush()
        telemetry.shutdown()
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
