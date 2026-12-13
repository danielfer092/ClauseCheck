"""Unit tests for IngestLegalDocumentsUseCase."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from uuid import UUID, uuid4

import pytest

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.entities.legal_document import ParsedClauseDraft, ParsedLegalDocument
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import EmbeddingDimensionError, TenantIsolationViolationError


class _FakeParser:
    def __init__(self, docs: list[ParsedLegalDocument]) -> None:
        self._docs = docs

    async def parse_source(self, source_path: str) -> list[ParsedLegalDocument]:
        return self._docs


class _SpyEmbeddingProvider:
    def __init__(self, vectors: list[list[float]] | None = None) -> None:
        self.calls: list[list[str]] = []
        self._vectors = vectors

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        if self._vectors is not None:
            return self._vectors
        return [[0.25] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        return [0.25] * EMBEDDING_DIMENSION


class _FakeNormativeRepository:
    def __init__(self) -> None:
        self.upserted: list[NormativeChunk] = []

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        self.upserted.extend(chunks)
        return [chunk.id for chunk in chunks]

    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None:
        return None

    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]:
        return []

    async def find_by_article_refs(
        self,
        tenant_id: str,
        norm_name: str,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        return []

    async def find_public_law_by_article_refs(
        self,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        return []


def _sample_public_doc() -> ParsedLegalDocument:
    return ParsedLegalDocument(
        source_document="data/legal_corpus/public/eu_ai_act_2024_1689.yaml",
        norm_name="EU AI Act",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        default_valid_from=date(2026, 8, 2),
        clauses=[
            ParsedClauseDraft(
                article_ref="Art. 6(2)",
                section_path="Chapter III > High-Risk AI Systems",
                valid_from=date(2026, 8, 2),
                cross_references=["Annex III"],
                content="AI systems referred to in Annex III shall be considered high-risk.",
            )
        ],
    )


def _sample_internal_doc() -> ParsedLegalDocument:
    return ParsedLegalDocument(
        source_document="data/legal_corpus/templates/internal_ai_policy_sample.yaml",
        norm_name="Corporate AI Policy",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        default_valid_from=date(2026, 1, 1),
        clauses=[
            ParsedClauseDraft(
                article_ref="Clause 1.1",
                section_path="Section 1 > Approved Providers",
                valid_from=date(2026, 1, 1),
                content="Only Gemini is approved for production workloads.",
            )
        ],
    )


async def test_ingest_public_law_binds_global_preserves_provenance_and_enriches_embedding() -> None:
    """Bind public_law to 'global', preserve provenance, and pass enriched embedding text."""
    parser = _FakeParser([_sample_public_doc()])
    embedder = _SpyEmbeddingProvider()
    repo = _FakeNormativeRepository()
    use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=embedder,
        repository=repo,
    )

    result = await use_case.execute(
        IngestLegalDocumentsRequest(source_path="data/legal_corpus/public")
    )

    assert result.documents_processed == 1
    assert result.chunks_parsed == 1
    assert result.chunks_persisted == 1
    assert len(result.persisted_chunk_ids) == 1
    assert result.norm_names == ["EU AI Act"]
    assert len(repo.upserted) == 1

    persisted = repo.upserted[0]
    assert persisted.tenant_id == GLOBAL_TENANT_ID
    assert persisted.source_document == "data/legal_corpus/public/eu_ai_act_2024_1689.yaml"
    assert persisted.section_path == "Chapter III > High-Risk AI Systems"
    assert persisted.content == "AI systems referred to in Annex III shall be considered high-risk."
    assert len(embedder.calls) == 1
    assert "EU AI Act | Art. 6(2) | Chapter III > High-Risk AI Systems" in embedder.calls[0][0]


async def test_ingest_public_law_rejects_private_tenant_before_embedding() -> None:
    """Reject private tenant override on public_law prior to calling embedding provider."""
    parser = _FakeParser([_sample_public_doc()])
    embedder = _SpyEmbeddingProvider()
    repo = _FakeNormativeRepository()
    use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=embedder,
        repository=repo,
    )

    with pytest.raises(TenantIsolationViolationError):
        await use_case.execute(
            IngestLegalDocumentsRequest(source_path="public.yaml", tenant_id="acme_corp")
        )
    assert embedder.calls == []
    assert repo.upserted == []


@pytest.mark.parametrize("bad_tenant", [None, "", "   ", "global", "GLOBAL"])
async def test_ingest_internal_policy_requires_valid_non_global_tenant(
    bad_tenant: str | None,
) -> None:
    """Reject missing, blank, or 'global' tenant_id on internal_policy documents."""
    parser = _FakeParser([_sample_internal_doc()])
    embedder = _SpyEmbeddingProvider()
    repo = _FakeNormativeRepository()
    use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=embedder,
        repository=repo,
    )

    with pytest.raises(TenantIsolationViolationError):
        await use_case.execute(
            IngestLegalDocumentsRequest(source_path="internal.yaml", tenant_id=bad_tenant)
        )
    assert embedder.calls == []
    assert repo.upserted == []


async def test_ingest_internal_policy_persists_under_tenant_and_validates_embeddings() -> None:
    """Persist internal_policy for acme_corp and abort before upsert on invalid embedding output."""
    parser = _FakeParser([_sample_internal_doc()])
    repo = _FakeNormativeRepository()
    good_use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=_SpyEmbeddingProvider(),
        repository=repo,
    )
    result = await good_use_case.execute(
        IngestLegalDocumentsRequest(source_path="internal.yaml", tenant_id="acme_corp")
    )
    assert result.chunks_persisted == 1
    assert repo.upserted[0].tenant_id == "acme_corp"

    bad_repo = _FakeNormativeRepository()
    bad_embedder = _SpyEmbeddingProvider(vectors=[[0.1] * 10])
    bad_use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=bad_embedder,
        repository=bad_repo,
    )
    with pytest.raises(EmbeddingDimensionError):
        await bad_use_case.execute(
            IngestLegalDocumentsRequest(source_path="internal.yaml", tenant_id="acme_corp")
        )
    assert bad_repo.upserted == []

    mismatch_embedder = _SpyEmbeddingProvider(vectors=[])
    mismatch_use_case = IngestLegalDocumentsUseCase(
        parser=parser,
        embedding_provider=mismatch_embedder,
        repository=bad_repo,
    )
    with pytest.raises(EmbeddingDimensionError):
        await mismatch_use_case.execute(
            IngestLegalDocumentsRequest(source_path="internal.yaml", tenant_id="acme_corp")
        )
    assert bad_repo.upserted == []
    assert isinstance(uuid4(), UUID)
