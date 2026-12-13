"""PostgreSQL + pgvector implementation of the NormativeRepository domain port."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from uuid import UUID

from pgvector.sqlalchemy import Vector
from sqlalchemy import Date, Integer, String, bindparam, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from domain.entities.audit import validate_tenant_id
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    NormativeChunk,
    SourceType,
    validate_embedding_vector,
)
from domain.exceptions import InvalidQueryError
from domain.services.reference_canonicalizer import canonicalize_article_ref
from infrastructure.persistence.postgres.models import NormativeChunkModel

_HYBRID_SEARCH_SQL = """
WITH candidate_chunks AS (
    SELECT *
    FROM normative_chunks
    WHERE (tenant_id = :tenant_id OR source_type = :public_law_source)
      AND valid_from <= :as_of_date
      AND (valid_until IS NULL OR valid_until >= :as_of_date)
),
semantic_ranked AS (
    SELECT
        id,
        ROW_NUMBER() OVER (
            ORDER BY
                embedding <=> :query_embedding ASC,
                hierarchy_level ASC,
                valid_from DESC,
                id ASC
        ) AS sem_rank
    FROM candidate_chunks
    ORDER BY embedding <=> :query_embedding ASC, hierarchy_level ASC, valid_from DESC, id ASC
    LIMIT :pool_limit
),
lexical_ranked AS (
    SELECT
        id,
        ROW_NUMBER() OVER (
            ORDER BY
                ts_rank_cd(search_vector, plainto_tsquery('simple', :query_text)) DESC,
                hierarchy_level ASC,
                valid_from DESC,
                id ASC
        ) AS lex_rank
    FROM candidate_chunks
    WHERE search_vector @@ plainto_tsquery('simple', :query_text)
    ORDER BY
        ts_rank_cd(search_vector, plainto_tsquery('simple', :query_text)) DESC,
        hierarchy_level ASC,
        valid_from DESC,
        id ASC
    LIMIT :pool_limit
),
fused AS (
    SELECT
        COALESCE(s.id, l.id) AS id,
        COALESCE(1.0 / (60.0 + s.sem_rank), 0.0)
            + COALESCE(1.0 / (60.0 + l.lex_rank), 0.0) AS rrf_score
    FROM semantic_ranked s
    FULL OUTER JOIN lexical_ranked l ON s.id = l.id
)
SELECT c.*
FROM fused f
JOIN candidate_chunks c ON c.id = f.id
ORDER BY f.rrf_score DESC, c.hierarchy_level ASC, c.valid_from DESC, c.id ASC
LIMIT :limit
"""


def _require_tenant_id(tenant_id: str) -> str:
    return validate_tenant_id(tenant_id)


def _require_query_text(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise InvalidQueryError(f"{field_name} must be a non-empty string.")
    return cleaned


class PostgresNormativeRepository:
    """Async PostgreSQL + pgvector adapter implementing NormativeRepository."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        """Upsert chunks idempotently by (tenant_id, norm_name, article_ref, valid_from)."""
        if not chunks:
            return []

        models = [NormativeChunkModel.from_domain(chunk) for chunk in chunks]
        persisted_ids: list[UUID] = []

        async with self._session_factory() as session, session.begin():
            for model in models:
                insert_stmt = pg_insert(NormativeChunkModel).values(
                    id=model.id,
                    tenant_id=model.tenant_id,
                    source_type=model.source_type,
                    hierarchy_level=model.hierarchy_level,
                    norm_name=model.norm_name,
                    article_ref=model.article_ref,
                    valid_from=model.valid_from,
                    valid_until=model.valid_until,
                    cross_references=model.cross_references,
                    source_document=model.source_document,
                    section_path=model.section_path,
                    content=model.content,
                    embedding=model.embedding,
                )
                upsert_stmt = insert_stmt.on_conflict_do_update(
                    constraint="uq_normative_chunks_version",
                    set_={
                        "source_type": insert_stmt.excluded.source_type,
                        "hierarchy_level": insert_stmt.excluded.hierarchy_level,
                        "valid_until": insert_stmt.excluded.valid_until,
                        "cross_references": insert_stmt.excluded.cross_references,
                        "source_document": insert_stmt.excluded.source_document,
                        "section_path": insert_stmt.excluded.section_path,
                        "content": insert_stmt.excluded.content,
                        "embedding": insert_stmt.excluded.embedding,
                        "updated_at": func.now(),
                    },
                ).returning(NormativeChunkModel.id)

                result = await session.execute(upsert_stmt)
                persisted_ids.append(result.scalar_one())

        return persisted_ids

    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None:
        """Fetch a chunk by ID only if visible to tenant_id or marked public_law."""
        clean_tenant = _require_tenant_id(tenant_id)
        stmt = select(NormativeChunkModel).where(
            NormativeChunkModel.id == chunk_id,
            or_(
                NormativeChunkModel.tenant_id == clean_tenant,
                NormativeChunkModel.source_type == SourceType.PUBLIC_LAW.value,
            ),
        )
        async with self._session_factory() as session:
            result = await session.execute(stmt)
            row = result.scalar_one_or_none()
            return row.to_domain() if row is not None else None

    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]:
        """Retrieve active tenant-visible chunks ranked by semantic + lexical RRF."""
        clean_tenant = _require_tenant_id(tenant_id)
        clean_query = _require_query_text(query_text, "query_text")
        if isinstance(limit, bool) or limit < 1:
            raise InvalidQueryError("limit must be an integer >= 1.")
        validated_embedding = validate_embedding_vector(query_embedding)
        pool_limit = max(limit * 3, 30)

        raw_stmt = text(_HYBRID_SEARCH_SQL).bindparams(
            bindparam("tenant_id", value=clean_tenant, type_=String),
            bindparam("public_law_source", value=SourceType.PUBLIC_LAW.value, type_=String),
            bindparam("as_of_date", value=as_of_date, type_=Date),
            bindparam("query_text", value=clean_query, type_=String),
            bindparam(
                "query_embedding",
                value=validated_embedding,
                type_=Vector(EMBEDDING_DIMENSION),
            ),
            bindparam("pool_limit", value=pool_limit, type_=Integer),
            bindparam("limit", value=limit, type_=Integer),
        )
        orm_stmt = select(NormativeChunkModel).from_statement(raw_stmt)

        async with self._session_factory() as session:
            result = await session.execute(orm_stmt)
            rows = result.scalars().all()
            return [row.to_domain() for row in rows]

    async def find_by_article_refs(
        self,
        tenant_id: str,
        norm_name: str,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        """Resolve active cross-referenced articles for norm_name under tenant isolation."""
        clean_tenant = _require_tenant_id(tenant_id)
        clean_norm = _require_query_text(norm_name, "norm_name")
        clean_refs = list(
            dict.fromkeys(canonicalize_article_ref(ref) for ref in article_refs if ref.strip())
        )
        if not clean_refs:
            return []

        stmt = (
            select(NormativeChunkModel)
            .where(
                or_(
                    NormativeChunkModel.tenant_id == clean_tenant,
                    NormativeChunkModel.source_type == SourceType.PUBLIC_LAW.value,
                ),
                NormativeChunkModel.norm_name == clean_norm,
                NormativeChunkModel.article_ref.in_(clean_refs),
                NormativeChunkModel.valid_from <= as_of_date,
                or_(
                    NormativeChunkModel.valid_until.is_(None),
                    NormativeChunkModel.valid_until >= as_of_date,
                ),
            )
            .order_by(
                NormativeChunkModel.hierarchy_level.asc(),
                NormativeChunkModel.article_ref.asc(),
                NormativeChunkModel.valid_from.desc(),
                NormativeChunkModel.id.asc(),
            )
        )
        async with self._session_factory() as session:
            result = await session.execute(stmt)
            rows = result.scalars().all()
            return [row.to_domain() for row in rows]

    async def find_public_law_by_article_refs(
        self,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        """Resolve active public_law chunks matching canonical article_refs across all norms."""
        clean_refs = list(
            dict.fromkeys(canonicalize_article_ref(ref) for ref in article_refs if ref.strip())
        )
        if not clean_refs:
            return []

        stmt = (
            select(NormativeChunkModel)
            .where(
                NormativeChunkModel.source_type == SourceType.PUBLIC_LAW.value,
                NormativeChunkModel.article_ref.in_(clean_refs),
                NormativeChunkModel.valid_from <= as_of_date,
                or_(
                    NormativeChunkModel.valid_until.is_(None),
                    NormativeChunkModel.valid_until >= as_of_date,
                ),
            )
            .order_by(
                NormativeChunkModel.hierarchy_level.asc(),
                NormativeChunkModel.norm_name.asc(),
                NormativeChunkModel.article_ref.asc(),
                NormativeChunkModel.valid_from.desc(),
                NormativeChunkModel.id.asc(),
            )
        )
        async with self._session_factory() as session:
            result = await session.execute(stmt)
            rows = result.scalars().all()
            return [row.to_domain() for row in rows]


__all__ = ["PostgresNormativeRepository"]
