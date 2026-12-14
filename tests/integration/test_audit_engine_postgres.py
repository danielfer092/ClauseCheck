"""PostgreSQL + pgvector integration tests for Sprint 3 audit engine and DB hardening."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from sqlalchemy import text

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.entities.audit import (
    AuditLLMOutput,
    CandidateFinding,
    GroundingStatus,
    GuardrailedPromptPayload,
)
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import EMBEDDING_DIMENSION, NormativeChunk, SourceType
from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    SignalCategory,
    SignalSource,
)
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_FILE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)


class _DeterministicEmbeddingProvider:
    """Offline deterministic 768-dim embedding generator for PostgreSQL integration tests."""

    def _embed_one(self, text_value: str) -> list[float]:
        digest = hashlib.sha256(text_value.encode("utf-8")).digest()
        return [(digest[i % len(digest)] + 1) / 256.0 for i in range(EMBEDDING_DIMENSION)]

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed_one(item) for item in texts]

    async def embed_query(self, text_value: str) -> list[float]:
        return self._embed_one(text_value)


async def test_init_db_idempotent_and_least_privilege_roles(
    db_manager: DatabaseManager,
) -> None:
    """Verify 2x idempotent init-db.sql and least-privilege DB role grants."""
    await db_manager.init_schema()
    await db_manager.init_schema()

    expected_privileges = [
        ("clausecheck_audit_ro", "SELECT", True),
        ("clausecheck_audit_ro", "INSERT", False),
        ("clausecheck_audit_ro", "UPDATE", False),
        ("clausecheck_audit_ro", "DELETE", False),
        ("clausecheck_ingest", "INSERT", True),
        ("clausecheck_ingest", "UPDATE", True),
    ]
    priv_query = text("SELECT has_table_privilege(:role, 'normative_chunks', :privilege)")

    async with db_manager.session() as session:
        for role, privilege, expected in expected_privileges:
            granted = (
                await session.execute(priv_query, {"role": role, "privilege": privilege})
            ).scalar_one()
            assert granted is expected


async def test_public_law_fallback_and_langgraph_audit_postgres_e2e(
    repository: PostgresNormativeRepository,
) -> None:
    """Verify find_public_law_by_article_refs and LangGraphAuditEngine against PostgreSQL."""
    embedder = _DeterministicEmbeddingProvider()
    ingest_uc = IngestLegalDocumentsUseCase(
        parser=YamlLegalDocumentParser(workspace_root=PROJECT_ROOT),
        embedding_provider=embedder,
        repository=repository,
    )
    await ingest_uc.execute(IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR)))
    await ingest_uc.execute(
        IngestLegalDocumentsRequest(source_path=str(INTERNAL_POLICY_FILE), tenant_id="tenant_a")
    )
    await ingest_uc.execute(
        IngestLegalDocumentsRequest(source_path=str(INTERNAL_POLICY_FILE), tenant_id="tenant_b")
    )

    public_2026 = await repository.find_public_law_by_article_refs(
        ["Art. 15", "Art. 6(1)", "POL-AI-001"],
        date(2026, 8, 2),
    )
    assert all(chunk.source_type == SourceType.PUBLIC_LAW for chunk in public_2026)
    assert {chunk.article_ref for chunk in public_2026} == {"Art. 15"}

    public_2027 = await repository.find_public_law_by_article_refs(
        ["Art. 15", "Art. 6(1)"],
        date(2027, 8, 2),
    )
    assert {chunk.article_ref for chunk in public_2027} == {"Art. 15", "Art. 6(1)"}

    class _GroundingAuditorLLM:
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
            target = next(
                (c for c in retrieved_chunks if c.article_ref == "POL-AI-001"),
                retrieved_chunks[0],
            )
            return AuditLLMOutput(
                findings=[
                    CandidateFinding(
                        risk_level=RiskLevel.HIGH,
                        source_file="app.py",
                        line_number=1,
                        evidence="import openai",
                        violated_clause_ref=target.article_ref,
                        chunk_id=target.id,
                        version_date=target.valid_from,
                        explanation="Unapproved Shadow AI provider detected.",
                    )
                ]
            )

    engine = LangGraphAuditEngine(
        embedding_provider=embedder,
        normative_repository=repository,
        auditor_llm=_GroundingAuditorLLM(),
        hybrid_search_limit=5,
        max_retrieved_chunks=20,
        max_cross_ref_hops=1,
    )
    assessment = PrefilterAssessment(
        repository_root_name="shadow-ai-repo",
        scanned_python_files=1,
        signals=[
            PrefilterSignal(
                category=SignalCategory.SHADOW_AI,
                source=SignalSource.PYTHON_AST,
                source_file="app.py",
                line_number=1,
                evidence="import openai",
                provider_name="openai",
                regulatory_tags=["internal_shadow_ai"],
            )
        ],
        requires_llm_audit=True,
        needs_human_review=False,
        candidate_regulatory_tags=["internal_shadow_ai"],
    )

    report = await engine.run_audit(
        tenant_id="tenant_a",
        audit_date=date(2026, 8, 2),
        assessment=assessment,
    )

    assert report.grounding_status == GroundingStatus.VERIFIED
    assert len(report.findings) == 1
    assert report.findings[0].citation_verified is True
    assert report.retrieved_chunks_count >= 1
    for prov in report.retrieved_provenance:
        if prov.source_type == SourceType.INTERNAL_POLICY:
            resolved = await repository.get_by_id(prov.chunk_id, "tenant_a")
            assert resolved is not None and resolved.tenant_id == "tenant_a"
            assert await repository.get_by_id(prov.chunk_id, "tenant_b") is None
