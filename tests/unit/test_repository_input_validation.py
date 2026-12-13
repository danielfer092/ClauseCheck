"""Unit tests for PostgresNormativeRepository input-validation preconditions."""

from __future__ import annotations

from datetime import date
from typing import Any
from uuid import uuid4

import pytest

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import (
    EmbeddingDimensionError,
    InvalidQueryError,
    TenantIsolationViolationError,
)
from domain.ports.normative_repository import NormativeRepository
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository


class _FailingSessionFactory:
    """Session factory spy that fails if any repository guard allows DB I/O."""

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Database session should not be opened on invalid/empty input.")


def _valid_embedding(value: float = 0.01) -> list[float]:
    return [value] * EMBEDDING_DIMENSION


def _make_repo() -> PostgresNormativeRepository:
    factory: Any = _FailingSessionFactory()
    return PostgresNormativeRepository(session_factory=factory)


def test_postgres_repository_implements_domain_port() -> None:
    """Verify PostgresNormativeRepository satisfies NormativeRepository protocol."""
    repo = _make_repo()
    assert isinstance(repo, NormativeRepository)


async def test_upsert_empty_sequence_returns_empty_without_db_io() -> None:
    """Upserting an empty sequence returns [] without opening a DB session."""
    repo = _make_repo()
    assert await repo.upsert_chunks([]) == []


async def test_upsert_requires_embeddings_on_all_chunks() -> None:
    """Reject chunks with embedding=None before touching the database."""
    repo = _make_repo()
    chunk_without_embedding = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 5",
        valid_from=date(2025, 2, 2),
        content="Prohibited practices.",
        embedding=None,
    )
    with pytest.raises(EmbeddingDimensionError):
        await repo.upsert_chunks([chunk_without_embedding])


@pytest.mark.parametrize("bad_tenant", ["", "   ", "\n\t"])
async def test_get_by_id_rejects_blank_tenant_id(bad_tenant: str) -> None:
    """Reject blank tenant_id in get_by_id prior to DB access."""
    repo = _make_repo()
    with pytest.raises(TenantIsolationViolationError):
        await repo.get_by_id(uuid4(), bad_tenant)


async def test_hybrid_search_input_guards() -> None:
    """Validate tenant_id, query_text, limit, and query_embedding before querying DB."""
    repo = _make_repo()
    valid_vec = _valid_embedding()
    as_of = date(2026, 8, 2)

    with pytest.raises(TenantIsolationViolationError):
        await repo.hybrid_search("   ", "biometrics", valid_vec, as_of)

    with pytest.raises(InvalidQueryError):
        await repo.hybrid_search("acme", "   ", valid_vec, as_of)

    with pytest.raises(InvalidQueryError):
        await repo.hybrid_search("acme", "biometrics", valid_vec, as_of, limit=0)

    with pytest.raises(InvalidQueryError):
        await repo.hybrid_search("acme", "biometrics", valid_vec, as_of, limit=-3)

    with pytest.raises(EmbeddingDimensionError):
        await repo.hybrid_search("acme", "biometrics", [0.1] * 10, as_of)

    with pytest.raises(EmbeddingDimensionError):
        await repo.hybrid_search("acme", "biometrics", [float("nan")] + [0.1] * 767, as_of)

    with pytest.raises(EmbeddingDimensionError):
        await repo.hybrid_search(
            "acme",
            "biometrics",
            [True] + [0.1] * 767,  # type: ignore[list-item]
            as_of,
        )


async def test_find_by_article_refs_input_guards() -> None:
    """Validate tenant_id and norm_name, and short-circuit empty article_refs."""
    repo = _make_repo()
    as_of = date(2026, 8, 2)

    with pytest.raises(TenantIsolationViolationError):
        await repo.find_by_article_refs("", "EU AI Act", ["Art. 6"], as_of)

    with pytest.raises(InvalidQueryError):
        await repo.find_by_article_refs("acme", "   ", ["Art. 6"], as_of)

    assert await repo.find_by_article_refs("acme", "EU AI Act", [], as_of) == []
    assert await repo.find_by_article_refs("acme", "EU AI Act", [" ", "\t"], as_of) == []


async def test_find_by_article_refs_canonicalizes_input_references() -> None:
    """Canonicalize article_refs prior to executing SQL IN predicate."""
    captured_params: list[object] = []

    class _EmptyScalars:
        def all(self) -> list[Any]:
            return []

    class _EmptyResult:
        def scalars(self) -> _EmptyScalars:
            return _EmptyScalars()

    class _RecordingSession:
        async def __aenter__(self) -> _RecordingSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, stmt: Any) -> _EmptyResult:
            compiled = stmt.compile()
            captured_params.append(dict(compiled.params))
            return _EmptyResult()

    def _recording_factory() -> _RecordingSession:
        return _RecordingSession()

    factory: Any = _recording_factory
    repo = PostgresNormativeRepository(session_factory=factory)
    await repo.find_by_article_refs(
        "acme",
        "EU AI Act",
        ["Anexo III", "Article 5.1.a", "annex iii"],
        date(2026, 8, 2),
    )

    assert len(captured_params) == 1
    param_values = list(captured_params[0].values())  # type: ignore[union-attr]
    assert ["Annex III", "Art. 5(1)(a)"] in param_values


@pytest.mark.parametrize("bad_tenant", ["../admin", "tenant;DROP", "acme corp", "a" * 65])
async def test_repository_rejects_malformed_tenant_id_allowlist(bad_tenant: str) -> None:
    """Zero-trust tenant_id allowlist blocks invalid identifiers prior to DB access."""
    repo = _make_repo()
    valid_vec = _valid_embedding()
    as_of = date(2026, 8, 2)

    with pytest.raises(TenantIsolationViolationError):
        await repo.get_by_id(uuid4(), bad_tenant)

    with pytest.raises(TenantIsolationViolationError):
        await repo.hybrid_search(bad_tenant, "biometrics", valid_vec, as_of)

    with pytest.raises(TenantIsolationViolationError):
        await repo.find_by_article_refs(bad_tenant, "EU AI Act", ["Art. 6"], as_of)


async def test_find_public_law_by_article_refs_guards_and_canonicalizes() -> None:
    """Short-circuit empty refs and canonicalize + bind public_law filter before DB query."""
    empty_repo = _make_repo()
    as_of = date(2026, 8, 2)
    assert await empty_repo.find_public_law_by_article_refs([], as_of) == []
    assert await empty_repo.find_public_law_by_article_refs(["  ", "\n"], as_of) == []

    captured_params: list[dict[str, Any]] = []

    class _EmptyScalars:
        def all(self) -> list[Any]:
            return []

    class _EmptyResult:
        def scalars(self) -> _EmptyScalars:
            return _EmptyScalars()

    class _RecordingSession:
        async def __aenter__(self) -> _RecordingSession:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def execute(self, stmt: Any) -> _EmptyResult:
            compiled = stmt.compile()
            captured_params.append(dict(compiled.params))
            return _EmptyResult()

    factory: Any = lambda: _RecordingSession()  # noqa: E731
    repo = PostgresNormativeRepository(session_factory=factory)
    await repo.find_public_law_by_article_refs(
        ["Anexo III", "Article 15", "annex iii"],
        as_of,
    )

    assert len(captured_params) == 1
    param_values = list(captured_params[0].values())
    assert ["Annex III", "Art. 15"] in param_values
    assert SourceType.PUBLIC_LAW.value in param_values
    assert as_of in param_values
