"""Integration tests for PostgresNormativeRepository against PostgreSQL 16 + pgvector."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import TenantIsolationViolationError
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository


def _basis_embedding(primary_index: int, primary_weight: float = 1.0) -> list[float]:
    vec = [0.001] * EMBEDDING_DIMENSION
    vec[primary_index] = primary_weight
    return vec


async def test_health_check_and_idempotent_schema_init(db_manager: DatabaseManager) -> None:
    """Verify pgvector health check succeeds and repeated init_schema is idempotent."""
    assert await db_manager.health_check() is True
    await db_manager.init_schema()
    assert await db_manager.health_check() is True


async def test_multi_tenant_isolation(repository: PostgresNormativeRepository) -> None:
    """Tenant A sees public_law + Tenant A, and never Tenant B across all read paths."""
    as_of = date(2026, 8, 10)
    shared_vec = _basis_embedding(0)

    public_chunk = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 50",
        valid_from=date(2026, 8, 2),
        content="Transparency obligations for generative AI.",
        embedding=shared_vec,
    )
    tenant_a_chunk = NormativeChunk(
        tenant_id="tenant_a",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="EU AI Act",
        article_ref="Policy-A1",
        valid_from=date(2026, 1, 1),
        content="Tenant A transparency guideline for generative AI.",
        embedding=shared_vec,
    )
    tenant_b_chunk = NormativeChunk(
        tenant_id="tenant_b",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="EU AI Act",
        article_ref="Policy-B1",
        valid_from=date(2026, 1, 1),
        content="Tenant B confidential generative AI secret policy.",
        embedding=shared_vec,
    )
    await repository.upsert_chunks([public_chunk, tenant_a_chunk, tenant_b_chunk])

    assert await repository.get_by_id(public_chunk.id, "tenant_a") == public_chunk
    assert await repository.get_by_id(tenant_a_chunk.id, "tenant_a") == tenant_a_chunk
    assert await repository.get_by_id(tenant_b_chunk.id, "tenant_a") is None

    search_results = await repository.hybrid_search(
        tenant_id="tenant_a",
        query_text="generative AI transparency",
        query_embedding=shared_vec,
        as_of_date=as_of,
        limit=10,
    )
    returned_ids = {chunk.id for chunk in search_results}
    assert public_chunk.id in returned_ids
    assert tenant_a_chunk.id in returned_ids
    assert tenant_b_chunk.id not in returned_ids

    ref_results = await repository.find_by_article_refs(
        tenant_id="tenant_a",
        norm_name="EU AI Act",
        article_refs=["Art. 50", "Policy-A1", "Policy-B1"],
        as_of_date=as_of,
    )
    assert {chunk.id for chunk in ref_results} == {public_chunk.id, tenant_a_chunk.id}


async def test_temporal_versioning_and_filtering(
    db_manager: DatabaseManager,
    repository: PostgresNormativeRepository,
) -> None:
    """Two temporal versions of the same article coexist and filter strictly by as_of_date."""
    vec = _basis_embedding(1)
    v1 = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2025, 2, 2),
        valid_until=date(2026, 8, 1),
        content="Transitional high-risk classification rules v1.",
        embedding=vec,
    )
    v2 = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2026, 8, 2),
        valid_until=None,
        content="Full enforcement high-risk classification rules v2.",
        embedding=vec,
    )
    await repository.upsert_chunks([v1, v2])

    async with db_manager.session() as session:
        count = (await session.execute(text("SELECT COUNT(*) FROM normative_chunks"))).scalar_one()
        assert count == 2

    assert (
        await repository.hybrid_search("acme", "high-risk classification", vec, date(2025, 2, 1))
        == []
    )
    assert (
        await repository.find_by_article_refs("acme", "EU AI Act", ["Art. 6"], date(2025, 2, 1))
        == []
    )

    mid_search = await repository.hybrid_search(
        "acme", "high-risk classification", vec, date(2026, 5, 1)
    )
    mid_refs = await repository.find_by_article_refs(
        "acme", "EU AI Act", ["Art. 6"], date(2026, 5, 1)
    )
    assert [c.id for c in mid_search] == [v1.id]
    assert [c.id for c in mid_refs] == [v1.id]

    late_search = await repository.hybrid_search(
        "acme", "high-risk classification", vec, date(2026, 8, 2)
    )
    late_refs = await repository.find_by_article_refs(
        "acme", "EU AI Act", ["Art. 6"], date(2026, 8, 2)
    )
    assert [c.id for c in late_search] == [v2.id]
    assert [c.id for c in late_refs] == [v2.id]


async def test_hybrid_search_rrf_and_cross_reference_resolution(
    repository: PostgresNormativeRepository,
) -> None:
    """Combine semantic vector ranking, exact lexical RRF boost, and cross-ref lookup."""
    as_of = date(2026, 8, 10)
    uniform_vec = _basis_embedding(10)

    annex_chunk = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Annex III",
        valid_from=date(2026, 8, 2),
        cross_references=["Art. 6"],
        content="Annex III lists high-risk biometric and critical infrastructure AI systems.",
        embedding=uniform_vec,
    )
    other_chunk = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 52",
        valid_from=date(2026, 8, 2),
        content="General governance documentation obligations.",
        embedding=uniform_vec,
    )
    semantic_only = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.NATIONAL_LAW,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2026, 8, 2),
        content="Classification framework for regulated systems.",
        embedding=_basis_embedding(50, primary_weight=5.0),
    )
    await repository.upsert_chunks([other_chunk, annex_chunk, semantic_only])

    lexical_boosted = await repository.hybrid_search(
        tenant_id="acme",
        query_text="Annex III",
        query_embedding=uniform_vec,
        as_of_date=as_of,
        limit=3,
    )
    assert lexical_boosted[0].id == annex_chunk.id

    semantic_boosted = await repository.hybrid_search(
        tenant_id="acme",
        query_text="nonexistent_lexical_token_xyz",
        query_embedding=_basis_embedding(50, primary_weight=5.0),
        as_of_date=as_of,
        limit=1,
    )
    assert [c.id for c in semantic_boosted] == [semantic_only.id]

    resolved = await repository.find_by_article_refs(
        tenant_id="acme",
        norm_name="EU AI Act",
        article_refs=annex_chunk.cross_references,
        as_of_date=as_of,
    )
    assert [c.id for c in resolved] == [semantic_only.id]


async def test_db_check_constraints_and_sql_injection_safety(
    db_manager: DatabaseManager,
    repository: PostgresNormativeRepository,
) -> None:
    """Enforce DB CHECK constraints on raw SQL and verify parameterized injection safety."""
    vec_literal = "[" + ",".join(["0.01"] * EMBEDDING_DIMENSION) + "]"

    with pytest.raises(IntegrityError):
        async with db_manager.engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO normative_chunks "
                    "(id, tenant_id, source_type, hierarchy_level, norm_name, article_ref, "
                    "valid_from, valid_until, cross_references, content, embedding) "
                    "VALUES (:id, 'global', 'internal_policy', 4, 'Spoof', 'Sec 1', "
                    "'2026-01-01', NULL, ARRAY[]::TEXT[], 'Spoofed policy', "
                    "CAST(:emb AS vector))"
                ),
                {"id": uuid4(), "emb": vec_literal},
            )

    with pytest.raises(IntegrityError):
        async with db_manager.engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO normative_chunks "
                    "(id, tenant_id, source_type, hierarchy_level, norm_name, article_ref, "
                    "valid_from, valid_until, cross_references, content, embedding) "
                    "VALUES (:id, 'global', 'public_law', 1, 'EU AI Act', 'Art. 99', "
                    "'2026-08-02', '2026-08-01', ARRAY[]::TEXT[], 'Bad dates', "
                    "CAST(:emb AS vector))"
                ),
                {"id": uuid4(), "emb": vec_literal},
            )

    private_chunk = NormativeChunk(
        tenant_id="secret-tenant",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Secret Corp Policy",
        article_ref="Sec. 1",
        valid_from=date(2026, 1, 1),
        content="Confidential internal policy.",
        embedding=_basis_embedding(2),
    )
    await repository.upsert_chunks([private_chunk])

    with pytest.raises(TenantIsolationViolationError):
        await repository.hybrid_search(
            tenant_id="' OR '1'='1",
            query_text="Confidential",
            query_embedding=_basis_embedding(2),
            as_of_date=date(2026, 6, 1),
            limit=10,
        )
    with pytest.raises(TenantIsolationViolationError):
        await repository.get_by_id(private_chunk.id, "' OR '1'='1")

    injected_results = await repository.hybrid_search(
        tenant_id="other-tenant",
        query_text="Confidential'; DROP TABLE normative_chunks; --",
        query_embedding=_basis_embedding(2),
        as_of_date=date(2026, 6, 1),
        limit=10,
    )
    assert injected_results == []
    assert await repository.get_by_id(private_chunk.id, "secret-tenant") is not None


async def test_idempotent_upsert_preserves_id_and_updates_in_place(
    db_manager: DatabaseManager,
    repository: PostgresNormativeRepository,
) -> None:
    """Upserting the same natural version key updates content/embedding and preserves id."""
    original = NormativeChunk(
        tenant_id="acme-corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME Policy",
        article_ref="Rule 1",
        valid_from=date(2026, 1, 1),
        valid_until=date(2026, 12, 31),
        cross_references=["Art. 5"],
        content="Original rule text.",
        embedding=_basis_embedding(3),
    )
    first_ids = await repository.upsert_chunks([original])
    assert first_ids == [original.id]

    replacement = NormativeChunk(
        id=uuid4(),
        tenant_id="acme-corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME Policy",
        article_ref="Rule 1",
        valid_from=date(2026, 1, 1),
        valid_until=None,
        cross_references=["Art. 5", "Art. 6"],
        content="Updated rule text.",
        embedding=_basis_embedding(4),
    )
    second_ids = await repository.upsert_chunks([replacement])
    assert second_ids == [original.id]

    async with db_manager.session() as session:
        count = (await session.execute(text("SELECT COUNT(*) FROM normative_chunks"))).scalar_one()
        assert count == 1

    fetched = await repository.get_by_id(original.id, "acme-corp")
    assert fetched is not None
    assert fetched.id == original.id
    assert fetched.content == "Updated rule text."
    assert fetched.valid_until is None
    assert fetched.cross_references == ["Art. 5", "Art. 6"]
