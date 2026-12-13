# Technical Design: 001-domain-and-persistence

**References:** `specs/001-domain-and-persistence/spec.md`, `specs/000-master-spec.md`, `.agent/rules/00-sdd-orchestrator.md`  
**Target Runtime Stack:** Python 3.11+, Pydantic 2.14+, SQLAlchemy 2.1+ (asyncio), `asyncpg` 0.32+, `pgvector` 0.5+, PostgreSQL 16

---

## 1. Architecture Layer Mapping

### Package Root & Import Resolution Convention
`src/` serves as the Python source root (no `src/__init__.py`). Top-level domain, application, and infrastructure modules are imported cleanly as `domain.*`, `application.*`, and `infrastructure.*`:
- `[tool.pytest.ini_options]`: `pythonpath = ["src"]`
- `[tool.mypy]`: `mypy_path = "src"`, `explicit_package_bases = true`
- `[tool.ruff.lint.isort]`: `known-first-party = ["domain", "application", "infrastructure"]`

### Target Files by Architectural Layer

| Layer | File Path | Action | Responsibility |
|---|---|---|---|
| **Domain** | `src/domain/__init__.py` | Create | Package marker |
| **Domain** | `src/domain/exceptions.py` | Create | Typed domain exception hierarchy (`DomainError` base) |
| **Domain** | `src/domain/entities/__init__.py` | Create | Re-export `NormativeChunk`, `AuditFinding`, enums, constants |
| **Domain** | `src/domain/entities/normative_chunk.py` | Create | `NormativeChunk`, `SourceType`, `HierarchyLevel`, invariants, `is_active_on()` |
| **Domain** | `src/domain/entities/audit_finding.py` | Create | `AuditFinding`, `RiskLevel`, grounding invariant |
| **Domain** | `src/domain/services/__init__.py` | Create | Re-export domain services |
| **Domain** | `src/domain/services/citation_verifier.py` | Create | Pure deterministic `verify_finding_citation()` service |
| **Domain** | `src/domain/ports/__init__.py` | Create | Re-export `NormativeRepository` |
| **Domain** | `src/domain/ports/normative_repository.py` | Create | Async `NormativeRepository` `Protocol` port |
| **Application** | `src/application/__init__.py` | Create | Package placeholder for Sprint 2+ use cases |
| **Infrastructure** | `src/infrastructure/__init__.py` | Create | Package marker |
| **Infrastructure** | `src/infrastructure/config.py` | Create | `PersistenceSettings` (`pydantic-settings`) |
| **Infrastructure** | `src/infrastructure/persistence/__init__.py` | Create | Package marker |
| **Infrastructure** | `src/infrastructure/persistence/postgres/__init__.py` | Create | Re-export `DatabaseManager`, `NormativeChunkModel`, `PostgresNormativeRepository` |
| **Infrastructure** | `src/infrastructure/persistence/postgres/database.py` | Create | `DatabaseManager` async engine, session factory, schema init, health check |
| **Infrastructure** | `src/infrastructure/persistence/postgres/models.py` | Create | SQLAlchemy `NormativeChunkModel` & domain mapping helpers |
| **Infrastructure** | `src/infrastructure/persistence/postgres/normative_repository.py` | Create | `PostgresNormativeRepository` implementing `NormativeRepository` |
| **Infrastructure** | `src/infrastructure/{entrypoints/{api,cli,mcp},llm,scanners}/__init__.py` | Create | Empty package markers for Sprint 2–4 adapters |
| **DB / Config** | `scripts/init-db.sql` | Modify | Idempotent `normative_chunks` table, constraints, and indexes |
| **DB / Config** | `pyproject.toml` | Modify | English description + `src` import paths for `pytest`, `mypy`, `ruff` |
| **DB / Config** | `.env.example` | Modify | English comments (preserving variable names and defaults) |
| **Tests (Unit)** | `tests/unit/test_domain_purity.py` | Create | AST-based dependency purity check across `src/domain/` |
| **Tests (Unit)** | `tests/unit/test_normative_chunk.py` | Create | Unit tests for `NormativeChunk` invariants and temporal bounds |
| **Tests (Unit)** | `tests/unit/test_audit_finding.py` | Create | Unit tests for `AuditFinding` and `verify_finding_citation()` |
| **Tests (Unit)** | `tests/unit/test_repository_input_validation.py` | Create | Unit tests for input validation guards on `PostgresNormativeRepository` |
| **Tests (Integration)** | `tests/integration/conftest.py` | Create | Async Postgres test fixtures, truncation/isolation lifecycle |
| **Tests (Integration)** | `tests/integration/test_postgres_normative_repository.py` | Create | Integration tests for tenant isolation, temporal versioning, RRF hybrid search, DB `CHECK` constraints, SQL parameterization, and upserts |

---

## 2. Domain Models, Value Objects, Services & Exceptions

### 2.1 Domain Exceptions (`src/domain/exceptions.py`)
`DomainError` subclasses `Exception` directly (NOT `ValueError`) so Pydantic v2 `@field_validator` / `@model_validator` hooks propagate exact typed domain exceptions without wrapping them in `pydantic.ValidationError`.

```python
class DomainError(Exception):
    """Base exception for all ClauseCheck domain rule violations."""


class InvalidNormativeChunkError(DomainError):
    """Raised when NormativeChunk fields or hierarchy invariants are invalid."""


class TenantIsolationViolationError(DomainError):
    """Raised on empty/spoofed tenant identifiers or tenant/source mismatches."""


class TemporalValidityError(DomainError):
    """Raised when valid_until precedes valid_from."""


class EmbeddingDimensionError(DomainError):
    """Raised when an embedding is missing, non-finite, or not length 768."""


class InvalidAuditFindingError(DomainError):
    """Raised when AuditFinding fields fail structural validation."""


class UnverifiedCitationError(DomainError):
    """Raised when citation_verified=True lacks grounding keys or fails verification."""


class InvalidQueryError(DomainError):
    """Raised when repository query inputs violate domain preconditions."""
```

### 2.2 `NormativeChunk` & Enumerations (`src/domain/entities/normative_chunk.py`)

```python
GLOBAL_TENANT_ID: Final[str] = "global"
EMBEDDING_DIMENSION: Final[int] = 768


class SourceType(StrEnum):
    PUBLIC_LAW = "public_law"
    INTERNAL_POLICY = "internal_policy"


class HierarchyLevel(IntEnum):
    EU_REGULATION = 1
    NATIONAL_LAW = 2
    OFFICIAL_GUIDELINE = 3
    INTERNAL_POLICY = 4
```

**`NormativeChunk(BaseModel)`** (`model_config = ConfigDict(frozen=True, extra="forbid")`):

| Field | Type | Default / Constraint | Validator Behavior |
|---|---|---|---|
| `id` | `UUID` | `Field(default_factory=uuid4)` | Validated UUID |
| `tenant_id` | `str` | Required | Stripped; blank -> `TenantIsolationViolationError` |
| `source_type` | `SourceType` | Required | `"public_law"` or `"internal_policy"` |
| `hierarchy_level` | `HierarchyLevel` | Required | Integer `1..4` |
| `norm_name` | `str` | Required | Stripped; blank -> `InvalidNormativeChunkError` |
| `article_ref` | `str` | Required | Stripped; blank -> `InvalidNormativeChunkError` |
| `valid_from` | `date` | Required | Strict `date` |
| `valid_until` | `date \| None` | `None` | Strict `date` or `None` |
| `cross_references` | `list[str]` | `Field(default_factory=list)` | Strip entries, drop blanks, deduplicate preserving order |
| `content` | `str` | Required | Stripped; blank -> `InvalidNormativeChunkError` |
| `embedding` | `list[float] \| None` | `None` | When present: reject `bool`, coerce finite numbers to `float`, enforce `len == 768` and `math.isfinite(x)` -> `EmbeddingDimensionError` |

**Model Validator (`mode="after"`):**
1. If `self.valid_until is not None and self.valid_until < self.valid_from`: raise `TemporalValidityError`.
2. If `self.source_type == SourceType.PUBLIC_LAW`:
   - `self.tenant_id != GLOBAL_TENANT_ID` -> raise `TenantIsolationViolationError`
   - `self.hierarchy_level not in {HierarchyLevel.EU_REGULATION, HierarchyLevel.NATIONAL_LAW, HierarchyLevel.OFFICIAL_GUIDELINE}` -> raise `InvalidNormativeChunkError`
3. If `self.source_type == SourceType.INTERNAL_POLICY`:
   - `self.tenant_id.lower() == GLOBAL_TENANT_ID` -> raise `TenantIsolationViolationError`
   - `self.hierarchy_level != HierarchyLevel.INTERNAL_POLICY` -> raise `InvalidNormativeChunkError`

**Behavior:**
```python
def is_active_on(self, as_of: date) -> bool:
    """Return True if the chunk is in force on `as_of` (inclusive bounds)."""
    if as_of < self.valid_from:
        return False
    return self.valid_until is None or as_of <= self.valid_until
```

### 2.3 `AuditFinding` (`src/domain/entities/audit_finding.py`)

```python
class RiskLevel(StrEnum):
    UNACCEPTABLE = "UNACCEPTABLE"
    HIGH = "HIGH"
    LIMITED = "LIMITED"
    MINIMAL = "MINIMAL"
```

**`AuditFinding(BaseModel)`** (`model_config = ConfigDict(frozen=True, extra="forbid")`):

| Field | Type | Default / Constraint | Validator Behavior |
|---|---|---|---|
| `risk_level` | `RiskLevel` | Required | `"UNACCEPTABLE" \| "HIGH" \| "LIMITED" \| "MINIMAL"` |
| `source_file` | `str` | Required | Stripped; blank -> `InvalidAuditFindingError` |
| `line_number` | `int \| None` | `None` | When present, `< 1` -> `InvalidAuditFindingError` |
| `evidence` | `str` | Required | Stripped; blank -> `InvalidAuditFindingError` |
| `violated_clause_ref` | `str` | Required | Stripped; blank -> `InvalidAuditFindingError` |
| `chunk_id` | `UUID \| None` | `None` | References grounding `NormativeChunk.id` |
| `version_date` | `date \| None` | `None` | References grounding `NormativeChunk.valid_from` |
| `explanation` | `str` | Required | Stripped; blank -> `InvalidAuditFindingError` |
| `required_artifact` | `str \| None` | `None` | When present, stripped; blank -> `InvalidAuditFindingError` |
| `needs_human_review` | `bool` | `False` | Boolean |
| `citation_verified` | `bool` | `False` | Boolean |

**Model Validator (`mode="after"`):**
- If `self.citation_verified` is `True` and (`self.chunk_id is None` or `self.version_date is None`): raise `UnverifiedCitationError`.

### 2.4 Citation Verification Service (`src/domain/services/citation_verifier.py`)

```python
def verify_finding_citation(
    finding: AuditFinding,
    retrieved_chunks: Sequence[NormativeChunk],
) -> AuditFinding:
    """Deterministically verify an AuditFinding against retrieved NormativeChunks."""
    if finding.chunk_id is None or finding.version_date is None:
        raise UnverifiedCitationError(
            "AuditFinding must specify chunk_id and version_date before citation verification."
        )

    for chunk in retrieved_chunks:
        if (
            chunk.id == finding.chunk_id
            and chunk.article_ref == finding.violated_clause_ref
            and chunk.valid_from == finding.version_date
        ):
            return finding.model_copy(update={"citation_verified": True})

    raise UnverifiedCitationError(
        f"Citation ({finding.chunk_id}, {finding.violated_clause_ref}, {finding.version_date}) "
        "does not match any retrieved NormativeChunk."
    )
```

---

## 3. Ports (Interfaces)

### `NormativeRepository` (`src/domain/ports/normative_repository.py`)
Pure `typing.Protocol` using only `collections.abc.Sequence`, `datetime.date`, `uuid.UUID`, and `domain.entities.normative_chunk.NormativeChunk`.

```python
@runtime_checkable
class NormativeRepository(Protocol):
    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        """Persist or update chunks idempotently by (tenant_id, norm_name, article_ref, valid_from)."""
        ...

    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None:
        """Fetch a chunk by ID only if owned by tenant_id or public_law."""
        ...

    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]:
        """Retrieve active tenant-visible chunks ranked by semantic + lexical fusion."""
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
```

**Adapter Input Preconditions (enforced prior to any DB I/O):**
- `upsert_chunks`: empty sequence returns `[]`; any chunk with `embedding is None` or invalid vector raises `EmbeddingDimensionError`.
- `get_by_id`: blank `tenant_id` raises `TenantIsolationViolationError`.
- `hybrid_search`: blank `tenant_id` -> `TenantIsolationViolationError`; blank `query_text` or `limit < 1` -> `InvalidQueryError`; invalid `query_embedding` (length `!= 768` or non-finite/bool) -> `EmbeddingDimensionError`.
- `find_by_article_refs`: blank `tenant_id` -> `TenantIsolationViolationError`; blank `norm_name` -> `InvalidQueryError`; empty or all-blank `article_refs` returns `[]`.

---

## 4. Persistence & External Contracts

### 4.1 PostgreSQL 16 + `pgvector` Schema (`scripts/init-db.sql`)

```sql
CREATE EXTENSION IF NOT EXISTS vector;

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
    content TEXT NOT NULL,
    embedding vector(768) NOT NULL,
    search_vector tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(norm_name, '') || ' ' || coalesce(article_ref, '')), 'A')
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
```

*Design Notes:*
- `'simple'` text search configuration is `IMMUTABLE` (required for `GENERATED ALWAYS ... STORED` columns) and preserves exact legal tokens (`Annex III`, `Art. 50`, multilingual policy terms) without language-specific stemming distortion.
- `uq_normative_chunks_version` allows multiple staggered enforcement versions of `(tenant_id, norm_name, article_ref)` to coexist with distinct `valid_from` dates.

### 4.2 Infrastructure Settings, Lifecycle & ORM Mapping
- **`src/infrastructure/config.py`:** `PersistenceSettings(BaseSettings)` (`extra="ignore"`, reads `.env` if present):
  - `database_url: str = "postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db"`
  - `embedding_dimension: int = 768` (validated `== 768`)
- **`src/infrastructure/persistence/postgres/database.py`:** `DatabaseManager`:
  - Owns `AsyncEngine` (`create_async_engine(..., pool_pre_ping=True)`) and `async_sessionmaker[AsyncSession]` (`expire_on_commit=False`).
  - `session()`: async context manager yielding `AsyncSession`.
  - `init_schema()`: runs idempotent `scripts/init-db.sql` DDL statements inside a transaction for local/test bootstrapping.
  - `health_check() -> bool`: executes `SELECT 1` and checks `SELECT 1 FROM pg_extension WHERE extname = 'vector'`.
  - `dispose()`: disposes the async engine cleanly.
- **`src/infrastructure/persistence/postgres/models.py`:** `Base(DeclarativeBase)` and `NormativeChunkModel(Base)` mapping `normative_chunks` (`pgvector.sqlalchemy.Vector(768)`, `ARRAY(Text)`, `TSVECTOR` computed column), plus `to_domain()` and `from_domain()` converters.

### 4.3 `PostgresNormativeRepository` Query Design (`src/infrastructure/persistence/postgres/normative_repository.py`)

- **`upsert_chunks(chunks)`:**
  Uses PostgreSQL `insert(NormativeChunkModel).values(...).on_conflict_do_update(constraint="uq_normative_chunks_version", set_={...}).returning(NormativeChunkModel.id)`. Preserves the existing row `id` on conflict updates so previously persisted citations remain stable, and returns persisted UUIDs in input order.
- **`get_by_id(chunk_id, tenant_id)`:**
  Strictly parameterized `SELECT` filtering `id = :chunk_id AND (tenant_id = :tenant_id OR source_type = 'public_law')`.
- **`hybrid_search(tenant_id, query_text, query_embedding, as_of_date, limit)`:**
  Executes a single parameterized Reciprocal Rank Fusion (`k = 60`) CTE query using `bindparam("query_embedding", type_=Vector(768))` (avoiding `:param::vector` syntax conflicts with `asyncpg`):
  1. `candidate_chunks`: enforces `(tenant_id = :tenant_id OR source_type = 'public_law') AND valid_from <= :as_of_date AND (valid_until IS NULL OR valid_until >= :as_of_date)` before any ranking.
  2. `semantic_ranked`: ranks top `GREATEST(:limit * 3, 30)` candidates by `embedding <=> :query_embedding ASC` (`sem_rank`).
  3. `lexical_ranked`: ranks top `GREATEST(:limit * 3, 30)` candidates matching `search_vector @@ plainto_tsquery('simple', :query_text)` by `ts_rank_cd(search_vector, plainto_tsquery('simple', :query_text)) DESC` (`lex_rank`). `plainto_tsquery` handles legal punctuation safely without query syntax errors.
  4. `fused`: `FULL OUTER JOIN` on `id`, computing `COALESCE(1.0 / (60.0 + sem_rank), 0.0) + COALESCE(1.0 / (60.0 + lex_rank), 0.0) AS rrf_score`, ordered by `rrf_score DESC, hierarchy_level ASC, valid_from DESC, id ASC`, capped by `LIMIT :limit`.
- **`find_by_article_refs(tenant_id, norm_name, article_refs, as_of_date)`:**
  Parameterized `SELECT` filtering `(tenant_id = :tenant_id OR source_type = 'public_law')`, `norm_name = :norm_name`, `article_ref = ANY(:article_refs)`, and temporal bounds, ordered by `hierarchy_level ASC, article_ref ASC, valid_from DESC, id ASC`.

### 4.4 AST Domain Purity Guard (`tests/unit/test_domain_purity.py`)
Scans every `.py` file under `src/domain/` with Python's `ast.parse`, inspects all `ast.Import` and `ast.ImportFrom` nodes, extracts top-level module names, and asserts zero overlap with:
`{"fastapi", "langchain", "langgraph", "sqlalchemy", "asyncpg", "pgvector", "pydantic_settings", "os", "dotenv"}`.

---

## 5. Traceability Matrix

| Requirement | Design Components | Verification |
|---|---|---|
| `[REQ-01]` Hexagonal Package & Tooling Readiness | `pyproject.toml`, `src/{domain,application,infrastructure}/**/__init__.py`, `.env.example` | `AC-01` (`uv run mypy src`, `uv run ruff check .`, `uv run pytest`) |
| `[REQ-02]` `NormativeChunk` Entity Contract | `src/domain/entities/normative_chunk.py` (`NormativeChunk`, `EMBEDDING_DIMENSION`), `src/domain/exceptions.py` | `AC-02`, `AC-03` (`tests/unit/test_normative_chunk.py`) |
| `[REQ-03]` Tenant-Source & Hierarchy Invariants | `SourceType`, `HierarchyLevel`, `NormativeChunk` validators, `TenantIsolationViolationError`, `InvalidNormativeChunkError` | `AC-02` (`tests/unit/test_normative_chunk.py`) |
| `[REQ-04]` Temporal Validity Invariants & Behavior | `NormativeChunk` temporal validator, `TemporalValidityError`, `NormativeChunk.is_active_on()` | `AC-03` (`tests/unit/test_normative_chunk.py`) |
| `[REQ-05]` `AuditFinding` & Citation Verification | `src/domain/entities/audit_finding.py` (`AuditFinding`, `RiskLevel`), `src/domain/services/citation_verifier.py` (`verify_finding_citation`), `UnverifiedCitationError` | `AC-04` (`tests/unit/test_audit_finding.py`) |
| `[REQ-06]` Async `NormativeRepository` Port | `src/domain/ports/normative_repository.py` (`NormativeRepository`), `InvalidQueryError` | `AC-05`–`AC-07`, `AC-09` (`tests/unit/test_repository_input_validation.py`, integration tests) |
| `[REQ-07]` Persistent Schema & DB Constraints | `scripts/init-db.sql`, `src/infrastructure/persistence/postgres/models.py` (`NormativeChunkModel`) | `AC-06`, `AC-08`, `AC-09` (`tests/integration/test_postgres_normative_repository.py`) |
| `[REQ-08]` Tenant Isolation & Temporal Filtering | `src/infrastructure/persistence/postgres/normative_repository.py` (`PostgresNormativeRepository`) | `AC-05`–`AC-08` (`tests/integration/test_postgres_normative_repository.py`) |
| `[REQ-09]` Async Settings & Lifecycle | `src/infrastructure/config.py` (`PersistenceSettings`), `src/infrastructure/persistence/postgres/database.py` (`DatabaseManager`) | `AC-09` (`tests/integration/conftest.py`, `test_postgres_normative_repository.py`) |
| `[REQ-10]` Automated Architectural Purity | `tests/unit/test_domain_purity.py` | `AC-01` (`tests/unit/test_domain_purity.py`) |
