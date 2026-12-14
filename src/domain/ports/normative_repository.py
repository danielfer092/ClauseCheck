"""Domain port interface for multi-tenant, temporal normative chunk persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Protocol, runtime_checkable
from uuid import UUID

from domain.entities.normative_chunk import NormativeChunk


@runtime_checkable
class NormativeRepository(Protocol):
    """Asynchronous repository contract for normative rules and hybrid retrieval."""

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        """Upsert chunks idempotently by (tenant_id, norm_name, article_ref, valid_from)."""
        ...

    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None:
        """Fetch a chunk by ID only if visible to tenant_id or marked public_law."""
        ...

    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]:
        """Retrieve active tenant-visible chunks ranked by semantic and lexical fusion."""
        ...

    async def find_by_article_refs(
        self,
        tenant_id: str,
        norm_name: str,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        """Resolve active cross-referenced articles for norm_name under tenant isolation."""
        ...

    async def find_public_law_by_article_refs(
        self,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        """Resolve active public_law chunks matching canonical article_refs across all norms."""
        ...
