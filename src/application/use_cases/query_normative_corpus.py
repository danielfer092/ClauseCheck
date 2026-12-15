"""Use case for read-only multi-tenant and bi-temporal normative corpus lookup."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

from application.dtos.artifacts import (
    QueryNormativeCorpusRequest,
    QueryNormativeCorpusResponse,
)
from domain.entities.artifacts import NormativeQueryResultItem
from domain.exceptions import InvalidQueryError
from domain.ports.compliance_artifacts import TextScrubberPort
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.normative_repository import NormativeRepository
from domain.services.audit_rules import validate_chunk_scope

_MAX_EXCERPT_CHARS: Final[int] = 1000


class QueryNormativeCorpusUseCase:
    """Execute read-only temporal hybrid search with strict tenant scope validation."""

    def __init__(
        self,
        *,
        embedding_provider: EmbeddingProvider,
        normative_repository: NormativeRepository,
        text_scrubber: TextScrubberPort | None = None,
    ) -> None:
        self._embedding_provider = embedding_provider
        self._normative_repository = normative_repository
        self._text_scrubber = text_scrubber

    async def execute(self, request: QueryNormativeCorpusRequest) -> QueryNormativeCorpusResponse:
        """Retrieve active tenant-visible normative chunks and map sanitized excerpts."""
        effective_date = request.as_of_date or datetime.now(UTC).date()
        embeddings = await self._embedding_provider.embed_texts([request.query])
        if not embeddings:
            raise InvalidQueryError("Embedding provider returned no vectors for query.")

        raw_chunks = await self._normative_repository.hybrid_search(
            tenant_id=request.tenant_id,
            query_text=request.query,
            query_embedding=embeddings[0],
            as_of_date=effective_date,
            limit=request.limit,
        )
        scoped_chunks = validate_chunk_scope(
            raw_chunks,
            tenant_id=request.tenant_id,
            audit_date=effective_date,
        )

        items: list[NormativeQueryResultItem] = []
        for chunk in scoped_chunks[: request.limit]:
            raw_content = chunk.content.strip()
            if self._text_scrubber is not None:
                raw_content = self._text_scrubber.scrub(raw_content)
            if len(raw_content) > _MAX_EXCERPT_CHARS:
                excerpt = raw_content[: _MAX_EXCERPT_CHARS - 3].rstrip() + "..."
            else:
                excerpt = raw_content
            items.append(
                NormativeQueryResultItem(
                    chunk_id=chunk.id,
                    norm_name=chunk.norm_name,
                    article_ref=chunk.article_ref,
                    source_type=chunk.source_type,
                    hierarchy_level=chunk.hierarchy_level,
                    valid_from=chunk.valid_from,
                    valid_until=chunk.valid_until,
                    cross_references=list(chunk.cross_references),
                    excerpt=excerpt,
                )
            )

        return QueryNormativeCorpusResponse(
            tenant_id=request.tenant_id,
            as_of_date=effective_date,
            total_returned=len(items),
            items=items,
        )
