CREATE EXTENSION IF NOT EXISTS vector;

DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS pgaudit;
EXCEPTION
    WHEN undefined_file OR feature_not_supported OR insufficient_privilege THEN
        RAISE NOTICE 'pgaudit extension unavailable or insufficient privilege; relying on log_statement=ddl';
END
$$;

CREATE TABLE IF NOT EXISTS normative_chunks (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    hierarchy_level SMALLINT NOT NULL,
    norm_name TEXT NOT NULL,
    article_ref TEXT NOT NULL,
    valid_from DATE NOT NULL,
    valid_until DATE NULL,
    cross_references TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    source_document TEXT NULL,
    section_path TEXT NULL,
    content TEXT NOT NULL,
    embedding vector(768) NOT NULL,
    search_vector tsvector GENERATED ALWAYS AS (
        setweight(
            to_tsvector('simple', coalesce(norm_name, '') || ' ' || coalesce(article_ref, '')),
            'A'
        )
        || setweight(to_tsvector('simple', coalesce(content, '')), 'B')
    ) STORED,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_normative_chunks_version
        UNIQUE (tenant_id, norm_name, article_ref, valid_from),
    CONSTRAINT ck_normative_chunks_source_type
        CHECK (source_type IN ('public_law', 'internal_policy')),
    CONSTRAINT ck_normative_chunks_hierarchy_range
        CHECK (hierarchy_level BETWEEN 1 AND 4),
    CONSTRAINT ck_normative_chunks_tenant_source_hierarchy
        CHECK (
            (
                source_type = 'public_law'
                AND tenant_id = 'global'
                AND hierarchy_level IN (1, 2, 3)
            )
            OR (
                source_type = 'internal_policy'
                AND btrim(tenant_id) <> ''
                AND lower(btrim(tenant_id)) <> 'global'
                AND hierarchy_level = 4
            )
        ),
    CONSTRAINT ck_normative_chunks_temporal_bounds
        CHECK (valid_until IS NULL OR valid_until >= valid_from),
    CONSTRAINT ck_normative_chunks_non_empty_fields
        CHECK (
            btrim(norm_name) <> ''
            AND btrim(article_ref) <> ''
            AND btrim(content) <> ''
        )
);

CREATE INDEX IF NOT EXISTS idx_normative_chunks_embedding_hnsw
    ON normative_chunks
    USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_normative_chunks_search_vector_gin
    ON normative_chunks
    USING gin (search_vector);

CREATE INDEX IF NOT EXISTS idx_normative_chunks_cross_refs_gin
    ON normative_chunks
    USING gin (cross_references);

CREATE INDEX IF NOT EXISTS idx_normative_chunks_tenant_temporal
    ON normative_chunks (tenant_id, source_type, valid_from, valid_until);

CREATE INDEX IF NOT EXISTS idx_normative_chunks_norm_article
    ON normative_chunks (norm_name, article_ref);

ALTER TABLE normative_chunks
    ADD COLUMN IF NOT EXISTS source_document TEXT NULL;

ALTER TABLE normative_chunks
    ADD COLUMN IF NOT EXISTS section_path TEXT NULL;

CREATE INDEX IF NOT EXISTS idx_normative_chunks_public_article_temporal
    ON normative_chunks (article_ref, valid_from, valid_until)
    WHERE source_type = 'public_law';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_ingest') THEN
        CREATE ROLE clausecheck_ingest NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_audit_ro') THEN
        CREATE ROLE clausecheck_audit_ro NOLOGIN;
    END IF;
    REVOKE ALL ON TABLE normative_chunks FROM PUBLIC;
    GRANT SELECT, INSERT, UPDATE ON TABLE normative_chunks TO clausecheck_ingest;
    GRANT SELECT ON TABLE normative_chunks TO clausecheck_audit_ro;
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Insufficient privilege for role management/grants; assuming managed database role.';
END
$$;
