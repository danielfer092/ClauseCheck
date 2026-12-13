"""SQLAlchemy ORM models for PostgreSQL + pgvector persistence."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any
from uuid import UUID

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    CheckConstraint,
    Computed,
    Date,
    DateTime,
    Index,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, TSVECTOR
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import EmbeddingDimensionError


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for infrastructure ORM models."""


class NormativeChunkModel(Base):
    """ORM model mapped to the `normative_chunks` table."""

    __tablename__ = "normative_chunks"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "norm_name",
            "article_ref",
            "valid_from",
            name="uq_normative_chunks_version",
        ),
        CheckConstraint(
            "source_type IN ('public_law', 'internal_policy')",
            name="ck_normative_chunks_source_type",
        ),
        CheckConstraint(
            "hierarchy_level BETWEEN 1 AND 4",
            name="ck_normative_chunks_hierarchy_range",
        ),
        CheckConstraint(
            "(source_type = 'public_law' AND tenant_id = 'global' "
            "AND hierarchy_level IN (1, 2, 3)) "
            "OR (source_type = 'internal_policy' AND btrim(tenant_id) <> '' "
            "AND lower(btrim(tenant_id)) <> 'global' AND hierarchy_level = 4)",
            name="ck_normative_chunks_tenant_source_hierarchy",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until >= valid_from",
            name="ck_normative_chunks_temporal_bounds",
        ),
        CheckConstraint(
            "btrim(norm_name) <> '' AND btrim(article_ref) <> '' AND btrim(content) <> ''",
            name="ck_normative_chunks_non_empty_fields",
        ),
        Index(
            "idx_normative_chunks_embedding_hnsw",
            "embedding",
            postgresql_using="hnsw",
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
        Index("idx_normative_chunks_search_vector_gin", "search_vector", postgresql_using="gin"),
        Index("idx_normative_chunks_cross_refs_gin", "cross_references", postgresql_using="gin"),
        Index(
            "idx_normative_chunks_tenant_temporal",
            "tenant_id",
            "source_type",
            "valid_from",
            "valid_until",
        ),
        Index("idx_normative_chunks_norm_article", "norm_name", "article_ref"),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    source_type: Mapped[str] = mapped_column(Text, nullable=False)
    hierarchy_level: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    norm_name: Mapped[str] = mapped_column(Text, nullable=False)
    article_ref: Mapped[str] = mapped_column(Text, nullable=False)
    valid_from: Mapped[date] = mapped_column(Date, nullable=False)
    valid_until: Mapped[date | None] = mapped_column(Date, nullable=True)
    cross_references: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        server_default=text("ARRAY[]::TEXT[]"),
    )
    source_document: Mapped[str | None] = mapped_column(Text, nullable=True)
    section_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[Any] = mapped_column(Vector(EMBEDDING_DIMENSION), nullable=False)
    search_vector: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed(
            "setweight(to_tsvector('simple', coalesce(norm_name, '') || ' ' "
            "|| coalesce(article_ref, '')), 'A') "
            "|| setweight(to_tsvector('simple', coalesce(content, '')), 'B')",
            persisted=True,
        ),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    @classmethod
    def from_domain(cls, chunk: NormativeChunk) -> NormativeChunkModel:
        """Convert a domain NormativeChunk into an ORM model instance."""
        if chunk.embedding is None:
            raise EmbeddingDimensionError(
                f"NormativeChunk {chunk.id} requires a {EMBEDDING_DIMENSION}-dim embedding."
            )
        return cls(
            id=chunk.id,
            tenant_id=chunk.tenant_id,
            source_type=chunk.source_type.value,
            hierarchy_level=int(chunk.hierarchy_level),
            norm_name=chunk.norm_name,
            article_ref=chunk.article_ref,
            valid_from=chunk.valid_from,
            valid_until=chunk.valid_until,
            cross_references=list(chunk.cross_references),
            source_document=chunk.source_document,
            section_path=chunk.section_path,
            content=chunk.content,
            embedding=list(chunk.embedding),
        )

    def to_domain(self) -> NormativeChunk:
        """Convert this ORM row into an immutable domain NormativeChunk."""
        return NormativeChunk(
            id=self.id,
            tenant_id=self.tenant_id,
            source_type=SourceType(self.source_type),
            hierarchy_level=HierarchyLevel(self.hierarchy_level),
            norm_name=self.norm_name,
            article_ref=self.article_ref,
            valid_from=self.valid_from,
            valid_until=self.valid_until,
            cross_references=list(self.cross_references),
            source_document=self.source_document,
            section_path=self.section_path,
            content=self.content,
            embedding=[float(value) for value in self.embedding],
        )
