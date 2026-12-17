"""End-to-end tests for the 20-case Ragas evaluation suite and quota rate limiter."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from sqlalchemy import text

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.config import EmbeddingSettings, LLMSettings, PersistenceSettings
from infrastructure.evaluation import (
    LiveRagasEvaluator,
    OfflineDeterministicEvaluator,
    load_eval_dataset,
)
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter, OutboundRateLimiterConfig
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EVAL_DATASET_PATH = PROJECT_ROOT / "data" / "eval" / "clausecheck_eval_20.yaml"
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_FILE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)


def _build_ragas_judges(
    llm_cfg: LLMSettings,
    emb_cfg: EmbeddingSettings,
) -> tuple[object, object]:
    """Build real LangChain-backed Ragas LLM & Embeddings judges for optional [eval] E2E."""
    try:
        ragas_llms = importlib.import_module("ragas.llms")
        ragas_embeddings = importlib.import_module("ragas.embeddings")
    except ImportError as exc:
        pytest.skip(f"Optional Ragas LangChain wrappers unavailable: {exc}")
    llm_wrapper = ragas_llms.LangchainLLMWrapper
    emb_wrapper = ragas_embeddings.LangchainEmbeddingsWrapper

    if llm_cfg.llm_provider == "gemini" and llm_cfg.google_api_key is not None:
        from langchain_google_genai import ChatGoogleGenerativeAI, GoogleGenerativeAIEmbeddings

        chat = ChatGoogleGenerativeAI(
            model=llm_cfg.llm_model,
            api_key=llm_cfg.google_api_key,
            temperature=llm_cfg.llm_temperature,
        )
        emb = GoogleGenerativeAIEmbeddings(
            model=emb_cfg.embedding_model,
            api_key=llm_cfg.google_api_key,
            output_dimensionality=768,
        )
        return llm_wrapper(chat), emb_wrapper(emb)

    if llm_cfg.llm_provider == "ollama":
        try:
            langchain_ollama = importlib.import_module("langchain_ollama")
        except ImportError as exc:
            pytest.skip(f"Optional 'langchain_ollama' required for Ollama Ragas judge: {exc}")

        chat = langchain_ollama.ChatOllama(
            model=llm_cfg.llm_model,
            base_url=llm_cfg.ollama_base_url,
            temperature=llm_cfg.llm_temperature,
        )
        emb = langchain_ollama.OllamaEmbeddings(
            model=emb_cfg.embedding_model,
            base_url=emb_cfg.ollama_base_url,
        )
        return llm_wrapper(chat), emb_wrapper(emb)

    pytest.skip(
        f"No Ragas LangChain judge adapter configured for provider {llm_cfg.llm_provider!r}."
    )


@pytest.mark.e2e
def test_ragas_20_case_deterministic_eval_pipeline_e2e() -> None:
    """Execute the full 20-case evaluation corpus end-to-end against real scanner and guardrail."""
    dataset = load_eval_dataset(EVAL_DATASET_PATH)
    summary = OfflineDeterministicEvaluator().evaluate(dataset)

    assert summary.total_cases == 20
    assert summary.passed_cases == 20
    assert summary.failed_cases == 0
    serialized = json.dumps(summary.model_dump(mode="json"))
    assert "postgresql+asyncpg://" not in serialized
    assert "AIza" not in serialized


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_ragas_20_case_live_eval_with_rate_limiter_e2e() -> None:
    """Run live Ragas evaluation when optional 'eval' extra, PostgreSQL, and API keys exist."""
    try:
        importlib.import_module("ragas")
    except ImportError:
        pytest.skip("Optional 'eval' extra ('ragas') is not installed in active environment.")

    emb_cfg = EmbeddingSettings()
    llm_cfg = LLMSettings()
    if llm_cfg.llm_provider == "gemini":
        key = llm_cfg.google_api_key.get_secret_value().strip() if llm_cfg.google_api_key else ""
        if not key or key == "your_google_ai_studio_key_here":
            pytest.skip("GOOGLE_API_KEY is not configured for live Ragas E2E evaluation.")

    db_manager = DatabaseManager(PersistenceSettings().database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for live Ragas E2E evaluation.")

    try:
        await db_manager.init_schema()
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))

        embedder = create_embedding_provider(emb_cfg)
        repo = PostgresNormativeRepository(db_manager.session_factory)
        ingest_uc = IngestLegalDocumentsUseCase(
            parser=YamlLegalDocumentParser(workspace_root=PROJECT_ROOT),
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

        ragas_llm, ragas_embeddings = _build_ragas_judges(llm_cfg, emb_cfg)
        engine = LangGraphAuditEngine(
            embedding_provider=embedder,
            normative_repository=repo,
            auditor_llm=create_auditor_llm(llm_cfg),
        )
        use_case = RunComplianceAuditUseCase(
            audit_engine=engine,
            inline_scanner=InMemoryArtifactScanner(),
        )
        limiter = AsyncOutboundRateLimiter(
            OutboundRateLimiterConfig(
                rpm_limit=min(emb_cfg.embedding_rpm_limit, llm_cfg.llm_rpm_limit),
                burst_capacity=5,
                max_retries=llm_cfg.llm_max_retries,
                base_backoff_seconds=llm_cfg.llm_backoff_base_seconds,
                max_backoff_seconds=llm_cfg.llm_backoff_max_seconds,
                jitter_ratio=llm_cfg.llm_backoff_jitter_ratio,
            )
        )
        dataset = load_eval_dataset(EVAL_DATASET_PATH)
        summary = await LiveRagasEvaluator(
            audit_use_case=use_case,
            rate_limiter=limiter,
            llm_judge=ragas_llm,
            embeddings_judge=ragas_embeddings,
        ).evaluate(dataset)
        assert summary.total_cases == 20
        assert summary.failed_cases == 0
        assert summary.mean_ragas_scores
    finally:
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
