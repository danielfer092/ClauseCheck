"""Unit tests for the NormativeRepository domain port contract."""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from datetime import date
from typing import Protocol, get_type_hints
from uuid import UUID

from domain.entities.normative_chunk import NormativeChunk
from domain.ports.normative_repository import NormativeRepository


class _InMemoryStub:
    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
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


def test_normative_repository_is_runtime_checkable_protocol() -> None:
    """Verify NormativeRepository is a runtime_checkable Protocol satisfied by stub."""
    assert issubclass(NormativeRepository, Protocol)  # type: ignore[arg-type]
    stub = _InMemoryStub()
    assert isinstance(stub, NormativeRepository)


def test_normative_repository_declares_expected_async_signatures() -> None:
    """Verify all required async methods and parameter names exist on NormativeRepository."""
    expected_params = {
        "upsert_chunks": ["self", "chunks"],
        "get_by_id": ["self", "chunk_id", "tenant_id"],
        "hybrid_search": [
            "self",
            "tenant_id",
            "query_text",
            "query_embedding",
            "as_of_date",
            "limit",
        ],
        "find_by_article_refs": ["self", "tenant_id", "norm_name", "article_refs", "as_of_date"],
        "find_public_law_by_article_refs": ["self", "article_refs", "as_of_date"],
    }

    for method_name, param_names in expected_params.items():
        method = getattr(NormativeRepository, method_name)
        assert inspect.iscoroutinefunction(method)
        sig = inspect.signature(method)
        assert list(sig.parameters.keys()) == param_names
        hints = get_type_hints(method)
        assert "return" in hints
