"""Use case for deterministic, idempotent multi-tenant legal document ingestion."""

from __future__ import annotations

from application.dtos.ingestion import (
    IngestLegalDocumentsRequest,
    IngestLegalDocumentsResult,
)
from domain.entities.legal_document import ParsedLegalDocument
from domain.entities.normative_chunk import (
    GLOBAL_TENANT_ID,
    NormativeChunk,
    SourceType,
    validate_embedding_vector,
)
from domain.exceptions import EmbeddingDimensionError, TenantIsolationViolationError
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.legal_document_parser import LegalDocumentParser
from domain.ports.normative_repository import NormativeRepository


def _resolve_target_tenant(doc: ParsedLegalDocument, requested_tenant: str | None) -> str:
    if doc.source_type == SourceType.PUBLIC_LAW:
        if requested_tenant is not None:
            cleaned = requested_tenant.strip()
            if cleaned and cleaned != GLOBAL_TENANT_ID:
                raise TenantIsolationViolationError(
                    f"public_law document {doc.source_document!r} cannot be ingested under "
                    f"private tenant {cleaned!r}; public law must bind to {GLOBAL_TENANT_ID!r}."
                )
        return GLOBAL_TENANT_ID

    if requested_tenant is None:
        raise TenantIsolationViolationError(
            f"internal_policy document {doc.source_document!r} requires an explicit tenant_id."
        )
    cleaned = requested_tenant.strip()
    if not cleaned or cleaned.lower() == GLOBAL_TENANT_ID:
        raise TenantIsolationViolationError(
            f"internal_policy document {doc.source_document!r} requires a non-empty "
            "tenant_id distinct from 'global'."
        )
    return cleaned


def _build_embedding_input(chunk: NormativeChunk) -> str:
    header_parts = [chunk.norm_name, chunk.article_ref]
    if chunk.section_path:
        header_parts.append(chunk.section_path)
    return f"{' | '.join(header_parts)}\n{chunk.content}"


class IngestLegalDocumentsUseCase:
    """Orchestrates parsing, tenant validation, 768-dim embedding, and idempotent upsert."""

    def __init__(
        self,
        parser: LegalDocumentParser,
        embedding_provider: EmbeddingProvider,
        repository: NormativeRepository,
    ) -> None:
        self._parser = parser
        self._embedding_provider = embedding_provider
        self._repository = repository

    async def execute(self, request: IngestLegalDocumentsRequest) -> IngestLegalDocumentsResult:
        """Parse documents, validate tenant invariants, embed clauses, and upsert into storage."""
        documents = await self._parser.parse_source(request.source_path)
        if not documents:
            return IngestLegalDocumentsResult(
                documents_processed=0,
                chunks_parsed=0,
                chunks_persisted=0,
                persisted_chunk_ids=[],
                norm_names=[],
            )

        draft_chunks: list[NormativeChunk] = []
        norm_names: list[str] = []
        seen_norms: set[str] = set()

        for doc in documents:
            target_tenant = _resolve_target_tenant(doc, request.tenant_id)
            if doc.norm_name not in seen_norms:
                seen_norms.add(doc.norm_name)
                norm_names.append(doc.norm_name)

            for clause in doc.clauses:
                draft_chunks.append(
                    NormativeChunk(
                        tenant_id=target_tenant,
                        source_type=doc.source_type,
                        hierarchy_level=doc.hierarchy_level,
                        norm_name=doc.norm_name,
                        article_ref=clause.article_ref,
                        valid_from=clause.valid_from,
                        valid_until=clause.valid_until,
                        cross_references=list(clause.cross_references),
                        source_document=doc.source_document,
                        section_path=clause.section_path,
                        content=clause.content,
                        embedding=None,
                    )
                )

        embedding_inputs = [_build_embedding_input(chunk) for chunk in draft_chunks]
        vectors = await self._embedding_provider.embed_texts(embedding_inputs)

        if len(vectors) != len(draft_chunks):
            raise EmbeddingDimensionError(
                f"Embedding count mismatch: expected {len(draft_chunks)}, got {len(vectors)}."
            )

        embedded_chunks: list[NormativeChunk] = []
        for chunk, raw_vector in zip(draft_chunks, vectors, strict=True):
            validated = validate_embedding_vector(raw_vector)
            embedded_chunks.append(chunk.model_copy(update={"embedding": validated}))

        persisted_ids = await self._repository.upsert_chunks(embedded_chunks)
        return IngestLegalDocumentsResult(
            documents_processed=len(documents),
            chunks_parsed=len(draft_chunks),
            chunks_persisted=len(persisted_ids),
            persisted_chunk_ids=persisted_ids,
            norm_names=norm_names,
        )
