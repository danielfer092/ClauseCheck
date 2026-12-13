"""PostgreSQL + pgvector integration tests for the Sprint 2 legal ingestion pipeline."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from sqlalchemy import func, select

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.entities.normative_chunk import EMBEDDING_DIMENSION
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.models import NormativeChunkModel
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_FILE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)


class _DeterministicEmbeddingProvider:
    """Offline deterministic 768-dim embedding generator for DB integration tests."""

    def _embed_one(self, text: str) -> list[float]:
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        base = [(digest[i % len(digest)] + 1) / 256.0 for i in range(EMBEDDING_DIMENSION)]
        return base

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed_one(text) for text in texts]

    async def embed_query(self, text: str) -> list[float]:
        return self._embed_one(text)


async def test_public_corpus_idempotent_ingestion_provenance_and_temporal_xrefs(
    db_manager: DatabaseManager,
    repository: PostgresNormativeRepository,
) -> None:
    """Verify idempotent upsert, provenance columns, and staggered temporal cross-refs."""
    use_case = IngestLegalDocumentsUseCase(
        parser=YamlLegalDocumentParser(workspace_root=PROJECT_ROOT),
        embedding_provider=_DeterministicEmbeddingProvider(),
        repository=repository,
    )

    first = await use_case.execute(
        IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR))
    )
    second = await use_case.execute(
        IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR))
    )

    assert first.documents_processed == 3
    assert second.chunks_persisted == first.chunks_persisted

    async with db_manager.session() as session:
        total_rows = (
            await session.execute(select(func.count()).select_from(NormativeChunkModel))
        ).scalar_one()
    assert total_rows == first.chunks_persisted

    refs_2026 = await repository.find_by_article_refs(
        tenant_id="tenant_a",
        norm_name="EU AI Act",
        article_refs=["Anexo III", "Article 6(1)"],
        as_of_date=date(2026, 8, 2),
    )
    assert [chunk.article_ref for chunk in refs_2026] == ["Annex III"]
    assert refs_2026[0].source_document == "data/legal_corpus/public/eu_ai_act_2024_1689.yaml"
    assert refs_2026[0].section_path is not None

    refs_2027 = await repository.find_by_article_refs(
        tenant_id="tenant_a",
        norm_name="EU AI Act",
        article_refs=["Anexo III", "Article 6(1)"],
        as_of_date=date(2027, 8, 2),
    )
    assert {chunk.article_ref for chunk in refs_2027} == {"Annex III", "Art. 6(1)"}


async def test_internal_policy_ingestion_isolates_tenants_and_preserves_public_law(
    repository: PostgresNormativeRepository,
) -> None:
    """Isolate tenant internal policies across tenants and historical clause versions."""
    use_case = IngestLegalDocumentsUseCase(
        parser=YamlLegalDocumentParser(workspace_root=PROJECT_ROOT),
        embedding_provider=_DeterministicEmbeddingProvider(),
        repository=repository,
    )

    await use_case.execute(IngestLegalDocumentsRequest(source_path=str(PUBLIC_CORPUS_DIR)))
    internal_res = await use_case.execute(
        IngestLegalDocumentsRequest(
            source_path=str(INTERNAL_POLICY_FILE),
            tenant_id="acme_corp",
        )
    )
    assert internal_res.chunks_persisted == 3

    acme_2026 = await repository.find_by_article_refs(
        tenant_id="acme_corp",
        norm_name="Corporate Internal AI Governance Policy",
        article_refs=["Clause 1.1"],
        as_of_date=date(2026, 6, 1),
    )
    assert len(acme_2026) == 1
    assert acme_2026[0].valid_from == date(2026, 1, 1)

    acme_2025 = await repository.find_by_article_refs(
        tenant_id="acme_corp",
        norm_name="Corporate Internal AI Governance Policy",
        article_refs=["Clause 1.1"],
        as_of_date=date(2025, 6, 1),
    )
    assert len(acme_2025) == 1
    assert acme_2025[0].valid_until == date(2025, 12, 31)

    other_tenant = await repository.find_by_article_refs(
        tenant_id="other_corp",
        norm_name="Corporate Internal AI Governance Policy",
        article_refs=["Clause 1.1"],
        as_of_date=date(2026, 6, 1),
    )
    assert other_tenant == []

    other_public = await repository.find_by_article_refs(
        tenant_id="other_corp",
        norm_name="EU AI Act",
        article_refs=["Art. 5(1)(a)"],
        as_of_date=date(2025, 2, 2),
    )
    assert len(other_public) == 1
