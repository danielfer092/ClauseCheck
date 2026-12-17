"""Unit tests for persistence settings, SQL schema DDL, and ORM mapping."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from uuid import uuid4

import pytest

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import EmbeddingDimensionError
from infrastructure.config import PersistenceSettings
from infrastructure.persistence.postgres.database import _split_sql_statements
from infrastructure.persistence.postgres.models import NormativeChunkModel

PROJECT_ROOT = Path(__file__).resolve().parents[2]
INIT_DB_SQL = PROJECT_ROOT / "scripts" / "init-db.sql"
DOCKER_COMPOSE_YML = PROJECT_ROOT / "docker-compose.yml"


def test_persistence_settings_defaults_and_dimension_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Load defaults/overrides and reject embedding_dimension != 768."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("EMBEDDING_DIMENSION", raising=False)
    settings = PersistenceSettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.database_url.startswith("postgresql+asyncpg://")
    assert settings.embedding_dimension == 768

    custom = PersistenceSettings(
        _env_file=None,  # type: ignore[call-arg]
        database_url="postgresql+asyncpg://u:p@db.example:5432/custom_db",
        embedding_dimension=768,
    )
    assert custom.database_url.endswith("/custom_db")

    with pytest.raises(EmbeddingDimensionError):
        PersistenceSettings(_env_file=None, embedding_dimension=1536)  # type: ignore[call-arg]


def test_normative_chunk_model_round_trip_and_missing_embedding_guard() -> None:
    """Verify lossless domain <-> ORM conversion and reject None embedding."""
    embedding = [float(i) / 1000.0 for i in range(EMBEDDING_DIMENSION)]
    bounded = NormativeChunk(
        id=uuid4(),
        tenant_id="acme-corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME Security Policy",
        article_ref="Sec. 4.2",
        valid_from=date(2026, 1, 1),
        valid_until=date(2026, 12, 31),
        cross_references=["Sec. 4.3", "GDPR Art. 32"],
        source_document="policies/acme_security.yaml",
        section_path="Section 4 > External AI Controls",
        content="External LLM calls must be approved.",
        embedding=embedding,
    )
    model = NormativeChunkModel.from_domain(bounded)
    restored = model.to_domain()
    assert restored == bounded
    assert restored.source_document == "policies/acme_security.yaml"
    assert restored.section_path == "Section 4 > External AI Controls"

    open_ended = NormativeChunk(
        id=uuid4(),
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2026, 8, 2),
        valid_until=None,
        cross_references=[],
        content="High-risk AI systems.",
        embedding=embedding,
    )
    assert NormativeChunkModel.from_domain(open_ended).to_domain() == open_ended

    missing_embedding = open_ended.model_copy(update={"embedding": None})
    with pytest.raises(EmbeddingDimensionError):
        NormativeChunkModel.from_domain(missing_embedding)


def test_init_db_sql_contains_idempotent_schema_constraints_and_indexes() -> None:
    """Verify scripts/init-db.sql defines all required constraints, vector(768), and indexes."""
    sql = INIT_DB_SQL.read_text(encoding="utf-8")
    required_fragments = [
        "CREATE EXTENSION IF NOT EXISTS vector;",
        "CREATE TABLE IF NOT EXISTS normative_chunks",
        "vector(768) NOT NULL",
        "search_vector tsvector GENERATED ALWAYS AS",
        "to_tsvector('simple'",
        "uq_normative_chunks_version",
        "ck_normative_chunks_source_type",
        "ck_normative_chunks_hierarchy_range",
        "ck_normative_chunks_tenant_source_hierarchy",
        "ck_normative_chunks_temporal_bounds",
        "ck_normative_chunks_non_empty_fields",
        "idx_normative_chunks_embedding_hnsw",
        "idx_normative_chunks_search_vector_gin",
        "idx_normative_chunks_cross_refs_gin",
        "idx_normative_chunks_tenant_temporal",
        "idx_normative_chunks_norm_article",
        "source_document TEXT NULL",
        "section_path TEXT NULL",
        "ADD COLUMN IF NOT EXISTS source_document TEXT NULL",
        "ADD COLUMN IF NOT EXISTS section_path TEXT NULL",
        "idx_normative_chunks_public_article_temporal",
        "WHERE source_type = 'public_law'",
        "clausecheck_ingest",
        "clausecheck_audit_ro",
        "REVOKE ALL ON TABLE normative_chunks FROM PUBLIC",
        "GRANT SELECT, INSERT, UPDATE ON TABLE normative_chunks TO clausecheck_ingest",
        "GRANT SELECT ON TABLE normative_chunks TO clausecheck_audit_ro",
    ]
    for fragment in required_fragments:
        assert fragment in sql, f"Missing expected SQL DDL fragment: {fragment}"
    assert "PASSWORD" not in sql.upper()


def test_split_sql_statements_preserves_dollar_quoted_blocks() -> None:
    """Verify _split_sql_statements keeps DO $$ ... END $$; blocks intact as single statements."""
    sql = INIT_DB_SQL.read_text(encoding="utf-8")
    statements = _split_sql_statements(sql)
    do_blocks = [stmt for stmt in statements if stmt.lstrip().upper().startswith("DO $$")]
    assert len(do_blocks) == 2
    assert "pgaudit" in do_blocks[0]
    assert "clausecheck_ingest" in do_blocks[1]
    assert "clausecheck_audit_ro" in do_blocks[1]
    assert all(block.rstrip().endswith("$$") for block in do_blocks)


def test_docker_compose_binds_postgres_to_loopback_only() -> None:
    """Verify docker-compose.yml binds PostgreSQL strictly to 127.0.0.1."""
    compose = DOCKER_COMPOSE_YML.read_text(encoding="utf-8")
    assert '"127.0.0.1:5432:5432"' in compose
