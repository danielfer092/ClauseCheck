"""On-demand E2E test for real embedding ingestion, hybrid RRF search, and citation grounding."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import SourceType
from domain.services.citation_verifier import verify_finding_citation
from infrastructure.config import EmbeddingSettings, PersistenceSettings
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.llm.factory import create_embedding_provider
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_FILE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)


async def _ensure_provider_reachable(settings: EmbeddingSettings) -> None:
    if settings.llm_provider == "gemini":
        secret = (
            settings.google_api_key.get_secret_value().strip()
            if settings.google_api_key is not None
            else ""
        )
        if not secret or secret == "your_google_ai_studio_key_here":
            pytest.skip("GOOGLE_API_KEY is not configured for live Gemini E2E retrieval test.")
        return

    if settings.llm_provider == "ollama":
        base_url = settings.ollama_base_url.strip().rstrip("/")
        try:
            async with httpx.AsyncClient(base_url=base_url, timeout=3.0) as client:
                response = await client.get("/api/tags")
                response.raise_for_status()
        except Exception as exc:
            pytest.skip(f"Ollama server is not reachable at {base_url}: {exc}")


@pytest.mark.e2e
async def test_rag_ingestion_hybrid_rrf_temporal_tenant_and_citation_e2e() -> None:
    """Ingest real seed corpus and verify Top-3 recall, temporal cutoff, isolation, and citation."""
    emb_settings = EmbeddingSettings()
    await _ensure_provider_reachable(emb_settings)

    db_manager = DatabaseManager(PersistenceSettings().database_url)
    if not await db_manager.health_check():
        await db_manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for E2E retrieval test.")

    try:
        await db_manager.init_schema()
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))

        embedder = create_embedding_provider(emb_settings)
        repository = PostgresNormativeRepository(db_manager.session_factory)
        use_case = IngestLegalDocumentsUseCase(
            parser=YamlLegalDocumentParser(workspace_root=PROJECT_ROOT),
            embedding_provider=embedder,
            repository=repository,
        )

        public_res = await use_case.execute(
            IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR))
        )
        assert public_res.chunks_persisted > 0

        internal_res = await use_case.execute(
            IngestLegalDocumentsRequest(
                source_path=str(INTERNAL_POLICY_FILE),
                tenant_id="acme_corp",
            )
        )
        assert internal_res.chunks_persisted == 3

        # 1. Top-3 RRF recall for prohibited subliminal manipulation (Art. 5(1)(a))
        subliminal_query = "subliminal manipulation techniques prohibited AI practices"
        subliminal_vec = await embedder.embed_query(subliminal_query)
        subliminal_top3 = await repository.hybrid_search(
            tenant_id="acme_corp",
            query_text=subliminal_query,
            query_embedding=subliminal_vec,
            as_of_date=date(2026, 8, 2),
            limit=3,
        )
        assert any(c.article_ref == "Art. 5(1)(a)" for c in subliminal_top3)

        # 2. Top-3 RRF recall for Annex III high-risk AI classification
        high_risk_query = "high-risk AI systems biometrics Annex III classification"
        high_risk_vec = await embedder.embed_query(high_risk_query)
        high_risk_top3 = await repository.hybrid_search(
            tenant_id="acme_corp",
            query_text=high_risk_query,
            query_embedding=high_risk_vec,
            as_of_date=date(2026, 8, 2),
            limit=3,
        )
        assert any(c.article_ref in {"Art. 6(2)", "Annex III"} for c in high_risk_top3)

        # 3. Temporal cutoff: Art. 6(1) & Annex I (2027-08-02) excluded on 2026-08-02
        cutoff_query = "high-risk AI embedded in regulated products Annex I conformity assessment"
        cutoff_vec = await embedder.embed_query(cutoff_query)
        results_2026 = await repository.hybrid_search(
            tenant_id="acme_corp",
            query_text=cutoff_query,
            query_embedding=cutoff_vec,
            as_of_date=date(2026, 8, 2),
            limit=5,
        )
        assert all(c.article_ref not in {"Art. 6(1)", "Annex I"} for c in results_2026)
        assert all(
            c.valid_until is None or c.valid_until >= date(2026, 8, 2) for c in results_2026
        )

        results_2027 = await repository.hybrid_search(
            tenant_id="acme_corp",
            query_text=cutoff_query,
            query_embedding=cutoff_vec,
            as_of_date=date(2027, 8, 2),
            limit=5,
        )
        assert any(c.article_ref in {"Art. 6(1)", "Annex I"} for c in results_2027)

        # 4. Multi-tenant isolation across acme_corp vs other_corp
        shadow_query = (
            "Shadow AI unapproved external providers OpenAI Anthropic enterprise allowlist"
        )
        shadow_vec = await embedder.embed_query(shadow_query)
        acme_shadow = await repository.hybrid_search(
            tenant_id="acme_corp",
            query_text=shadow_query,
            query_embedding=shadow_vec,
            as_of_date=date(2026, 8, 2),
            limit=5,
        )
        assert any(
            c.tenant_id == "acme_corp" and c.source_type == SourceType.INTERNAL_POLICY
            for c in acme_shadow
        )

        other_shadow = await repository.hybrid_search(
            tenant_id="other_corp",
            query_text=shadow_query,
            query_embedding=shadow_vec,
            as_of_date=date(2026, 8, 2),
            limit=5,
        )
        assert all(
            c.tenant_id != "acme_corp" and c.source_type != SourceType.INTERNAL_POLICY
            for c in other_shadow
        )

        # 5. Deterministic canonical citation grounding
        art5_chunk = next(c for c in subliminal_top3 if c.article_ref == "Art. 5(1)(a)")
        candidate = AuditFinding(
            risk_level=RiskLevel.UNACCEPTABLE,
            source_file="src/nudge.py",
            line_number=12,
            evidence="subliminal_prompt()",
            violated_clause_ref="Artículo 5 (1) (a)",
            chunk_id=art5_chunk.id,
            version_date=art5_chunk.valid_from,
            explanation="Deploys subliminal manipulation techniques.",
            citation_verified=False,
        )
        verified = verify_finding_citation(candidate, subliminal_top3)
        assert verified.citation_verified is True
    finally:
        async with db_manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await db_manager.dispose()
