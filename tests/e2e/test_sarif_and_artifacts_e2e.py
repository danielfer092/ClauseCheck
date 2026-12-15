"""On-demand E2E tests for CLI SARIF v2.1.0, transparency artifacts, and fail-closed gates."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.entities.audit import AuditReport
from infrastructure.config import EmbeddingSettings, LLMSettings, PersistenceSettings
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.llm.factory import create_embedding_provider
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_FILE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)
_PLACEHOLDER_KEYS = {"", "your_google_ai_studio_key_here", "your_groq_api_key_here"}


def _assert_no_secrets_leaked(payload_text: str, *secrets: str) -> None:
    for secret in secrets:
        if secret:
            assert secret not in payload_text


@pytest.mark.e2e
def test_cli_sarif_and_transparency_export_clean_repo_e2e(tmp_path: Path) -> None:
    """Real uv run cli.audit exports SARIF/Model Card/Art.50/PR summary with zero secret leaks."""
    repo = tmp_path / "clean_repo"
    repo.mkdir()
    (repo / "service.py").write_text("def health() -> str:\n    return 'ok'\n", encoding="utf-8")
    (repo / "README.md").write_text("# Clean Service\nNo AI models.\n", encoding="utf-8")
    fake_secret = "cli_sarif_secret_" + ("0" * 16)
    (repo / ".env").write_text(f"SERVICE_TOKEN={fake_secret}\n", encoding="utf-8")

    sarif_out = tmp_path / "out" / "results.sarif"
    mc_out = tmp_path / "out" / "model-card.md"
    art50_out = tmp_path / "out" / "art50.md"
    pr_out = tmp_path / "out" / "pr-summary.md"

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

    proc = subprocess.run(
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
            "--sarif-out",
            str(sarif_out),
            "--model-card-out",
            str(mc_out),
            "--transparency-notice-out",
            str(art50_out),
            "--pr-comment-out",
            str(pr_out),
            "--fail-on-risk",
            "HIGH",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=90,
    )

    assert proc.returncode == 0, f"Unexpected stderr: {proc.stderr}"
    report = AuditReport.model_validate_json(proc.stdout)
    assert report.short_circuited is True

    for artifact in (sarif_out, mc_out, art50_out, pr_out):
        assert artifact.exists()
        _assert_no_secrets_leaked(artifact.read_text(encoding="utf-8"), fake_secret)

    sarif_json = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_json["version"] == "2.1.0"
    assert sarif_json["runs"][0]["results"] == []
    assert pr_out.read_text(encoding="utf-8").startswith("<!-- clausecheck-compliance-summary -->")
    _assert_no_secrets_leaked(proc.stdout + proc.stderr, fake_secret)


@pytest.mark.e2e
async def test_cli_live_postgres_sarif_export_and_gate_e2e(tmp_path: Path) -> None:
    """Real uv run cli.audit against live PostgreSQL + LLM exports artifacts before exit gate."""
    persistence = PersistenceSettings()
    emb_settings = EmbeddingSettings()
    llm_settings = LLMSettings()

    if emb_settings.llm_provider == "gemini":
        key = (
            emb_settings.google_api_key.get_secret_value().strip()
            if emb_settings.google_api_key is not None
            else ""
        )
        if key in _PLACEHOLDER_KEYS:
            pytest.skip("GOOGLE_API_KEY placeholder configured; skipping live LLM SARIF E2E.")
    elif emb_settings.llm_provider == "ollama":
        try:
            async with httpx.AsyncClient(
                base_url=emb_settings.ollama_base_url.rstrip("/"), timeout=3.0
            ) as client:
                resp = await client.get("/api/tags")
                resp.raise_for_status()
        except Exception as exc:
            pytest.skip(f"Ollama unreachable for live SARIF E2E: {exc}")

    db_manager = DatabaseManager(persistence.database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for SARIF E2E test.")

    await db_manager.init_schema()
    async with db_manager.engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE normative_chunks"))

    fake_secret = "cli_live_secret_" + ("0" * 16)
    try:
        repo = PostgresNormativeRepository(db_manager.session_factory)
        embedder = create_embedding_provider(emb_settings)
        ingest_uc = IngestLegalDocumentsUseCase(
            parser=YamlLegalDocumentParser(),
            embedding_provider=embedder,
            repository=repo,
        )
        await ingest_uc.execute(IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR)))
        await ingest_uc.execute(
            IngestLegalDocumentsRequest(
                source_path=str(INTERNAL_POLICY_FILE),
                tenant_id="acme_corp",
            )
        )

        target_repo = tmp_path / "high_risk_bio"
        target_repo.mkdir()
        (target_repo / "app.py").write_text(
            "from deepface import DeepFace\n"
            "def analyze_face(img_path: str) -> dict:\n"
            "    return DeepFace.analyze(img_path=img_path)\n",
            encoding="utf-8",
        )
        (target_repo / ".env").write_text(f"API_SECRET={fake_secret}\n", encoding="utf-8")

        sarif_out = tmp_path / "live" / "results.sarif"
        mc_out = tmp_path / "live" / "model-card.md"
        art50_out = tmp_path / "live" / "art50.md"
        pr_out = tmp_path / "live" / "pr-summary.md"

        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        src_dir = str(PROJECT_ROOT / "src")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
        env["DATABASE_URL"] = persistence.database_url
        env["SECURITY_AUDIT_STREAM"] = "stderr"

        proc = await asyncio.to_thread(
            subprocess.run,
            [
                "uv",
                "run",
                "python",
                "-m",
                "infrastructure.entrypoints.cli.audit",
                "--tenant-id",
                "acme_corp",
                "--repo",
                str(target_repo),
                "--audit-date",
                "2026-08-02",
                "--approved-provider",
                "gemini",
                "--sarif-out",
                str(sarif_out),
                "--model-card-out",
                str(mc_out),
                "--transparency-notice-out",
                str(art50_out),
                "--pr-comment-out",
                str(pr_out),
                "--fail-on-risk",
                "HIGH",
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )

        if proc.returncode == 1 and llm_settings.llm_provider == "gemini":
            pytest.skip(f"Live LLM provider call unavailable: {proc.stderr}")

        assert proc.returncode in (0, 2), f"Unexpected CLI failure: {proc.stderr}"
        report = AuditReport.model_validate_json(proc.stdout)
        for artifact in (sarif_out, mc_out, art50_out, pr_out):
            assert artifact.exists()
            _assert_no_secrets_leaked(
                artifact.read_text(encoding="utf-8"),
                fake_secret,
                persistence.database_url,
            )
        if report.overall_risk_level.value in {"HIGH", "UNACCEPTABLE"} or (
            report.grounding_status.value == "FAILED"
        ):
            assert proc.returncode == 2
        _assert_no_secrets_leaked(
            proc.stdout + proc.stderr,
            fake_secret,
            persistence.database_url,
        )
    finally:
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
