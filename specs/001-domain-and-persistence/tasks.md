# Task Breakdown: 001-domain-and-persistence

**References:** `specs/001-domain-and-persistence/spec.md`, `specs/001-domain-and-persistence/design.md`  
**Execution Discipline:** Strictly sequential inner-to-outer TDD (`RED -> GREEN -> REFACTOR`)

---

- [x] **TASK-01:** Bootstrap hexagonal package layout, tooling paths, English metadata, and AST domain purity guard
  - **Files:** `pyproject.toml`, `.env.example`, `src/domain/__init__.py`, `src/domain/entities/__init__.py`, `src/domain/services/__init__.py`, `src/domain/ports/__init__.py`, `src/application/__init__.py`, `src/infrastructure/__init__.py`, `src/infrastructure/persistence/__init__.py`, `src/infrastructure/persistence/postgres/__init__.py`, `src/infrastructure/entrypoints/__init__.py`, `src/infrastructure/entrypoints/api/__init__.py`, `src/infrastructure/entrypoints/cli/__init__.py`, `src/infrastructure/entrypoints/mcp/__init__.py`, `src/infrastructure/llm/__init__.py`, `src/infrastructure/scanners/__init__.py`, `tests/unit/test_domain_purity.py`
  - **Covers:** `[REQ-01]`, `[REQ-10]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_domain_purity.py` asserting that (a) `src/domain/` contains Python modules and imports cleanly as `domain`, (b) AST scanning across all `.py` files under `src/domain/` finds zero imports from `{"fastapi", "langchain", "langgraph", "sqlalchemy", "asyncpg", "pgvector", "pydantic_settings", "os", "dotenv"}`, and (c) the AST checker detects synthetic forbidden `import` and `from ... import` statements. Run pytest to verify initial failure before package and config wiring.
    - **GREEN:** Create all hexagonal `__init__.py` package markers; update `pyproject.toml` with an English description, `pythonpath = ["src"]` in `[tool.pytest.ini_options]`, `mypy_path = "src"` and `explicit_package_bases = true` in `[tool.mypy]`, and `known-first-party = ["domain", "application", "infrastructure"]` in `[tool.ruff.lint.isort]`; translate `.env.example` comments to English while preserving all variable names and defaults.
    - **REFACTOR:** Confirm `test_domain_purity.py`, strict `mypy`, and `ruff` pass with zero warnings.
  - **Verification:** `uv run pytest tests/unit/test_domain_purity.py` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-02:** Implement typed domain exceptions and `NormativeChunk` entity with ownership, hierarchy, embedding, and temporal invariants
  - **Files:** `src/domain/exceptions.py`, `src/domain/entities/normative_chunk.py`, `src/domain/entities/__init__.py`, `tests/unit/test_normative_chunk.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-04]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_normative_chunk.py` covering valid `public_law` (`tenant_id="global"`, levels `1..3`) and `internal_policy` (non-global `tenant_id`, level `4`) creation; `TenantIsolationViolationError` on blank `tenant_id`, `public_law` with non-`"global"` tenant, or `internal_policy` with `"global"`/`"GLOBAL"` tenant; `InvalidNormativeChunkError` on wrong `hierarchy_level` for `source_type` or blank `norm_name`/`article_ref`/`content`; `EmbeddingDimensionError` on length != `768`, `NaN`, `+Inf`, `-Inf`, or `bool` elements; `TemporalValidityError` when `valid_until < valid_from`; `is_active_on()` inclusive lower/upper bounds and open-ended `valid_until=None`; `cross_references` trimming, blank removal, and order-preserving deduplication; frozen immutability and `extra="forbid"`.
    - **GREEN:** Implement `DomainError(Exception)` hierarchy in `src/domain/exceptions.py` (inheriting from `Exception`, not `ValueError`, so Pydantic v2 propagates typed domain errors directly) and implement `GLOBAL_TENANT_ID`, `EMBEDDING_DIMENSION`, `SourceType`, `HierarchyLevel`, and `NormativeChunk` in `src/domain/entities/normative_chunk.py`.
    - **REFACTOR:** Re-export public symbols in `src/domain/entities/__init__.py`, eliminate duplication in string-trimming validators, and verify AST domain purity passes.
  - **Verification:** `uv run pytest tests/unit/test_normative_chunk.py tests/unit/test_domain_purity.py` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-03:** Implement `AuditFinding` entity and deterministic `verify_finding_citation` domain service
  - **Files:** `src/domain/entities/audit_finding.py`, `src/domain/entities/__init__.py`, `src/domain/services/citation_verifier.py`, `src/domain/services/__init__.py`, `tests/unit/test_audit_finding.py`
  - **Covers:** `[REQ-05]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_audit_finding.py` covering valid unverified and verified `AuditFinding` construction; `InvalidAuditFindingError` on blank `source_file`/`evidence`/`violated_clause_ref`/`explanation`, blank non-`None` `required_artifact`, or `line_number < 1`; `UnverifiedCitationError` when `citation_verified=True` with `chunk_id=None` or `version_date=None`; `verify_finding_citation()` returning a new immutable `AuditFinding` with `citation_verified=True` when a retrieved `NormativeChunk` matches `(id, article_ref, valid_from)` and raising `UnverifiedCitationError` on empty retrieved chunks or mismatch in any of `chunk_id`, `violated_clause_ref`, or `version_date`.
    - **GREEN:** Implement `RiskLevel` and `AuditFinding` in `src/domain/entities/audit_finding.py` and `verify_finding_citation()` in `src/domain/services/citation_verifier.py`.
    - **REFACTOR:** Re-export `RiskLevel` and `AuditFinding` in `src/domain/entities/__init__.py` and `verify_finding_citation` in `src/domain/services/__init__.py`; verify strict typing and AST purity.
  - **Verification:** `uv run pytest tests/unit/test_audit_finding.py tests/unit/test_domain_purity.py` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-04:** Define asynchronous `NormativeRepository` domain port
  - **Files:** `src/domain/ports/normative_repository.py`, `src/domain/ports/__init__.py`, `tests/unit/test_normative_repository_port.py`
  - **Covers:** `[REQ-06]`, `[REQ-10]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_normative_repository_port.py` asserting `NormativeRepository` is a `@runtime_checkable` `Protocol` exposing async methods `upsert_chunks`, `get_by_id`, `hybrid_search`, and `find_by_article_refs` with expected parameter names and annotations, and verifying a minimal in-memory stub satisfies `isinstance(stub, NormativeRepository)`.
    - **GREEN:** Implement `NormativeRepository` in `src/domain/ports/normative_repository.py` using only standard library and domain types, and export it from `src/domain/ports/__init__.py`.
    - **REFACTOR:** Confirm zero forbidden imports via `test_domain_purity.py` and full strict `mypy` compliance.
  - **Verification:** `uv run pytest tests/unit/test_normative_repository_port.py tests/unit/test_domain_purity.py` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-05:** Implement `PersistenceSettings`, idempotent PostgreSQL + `pgvector` schema (`scripts/init-db.sql`), SQLAlchemy `NormativeChunkModel`, and `DatabaseManager`
  - **Files:** `scripts/init-db.sql`, `src/infrastructure/config.py`, `src/infrastructure/persistence/postgres/models.py`, `src/infrastructure/persistence/postgres/database.py`, `src/infrastructure/persistence/postgres/__init__.py`, `tests/unit/test_persistence_config_and_mapping.py`
  - **Covers:** `[REQ-07]`, `[REQ-09]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_persistence_config_and_mapping.py` testing: (a) `PersistenceSettings` defaults and environment overrides plus rejection when `embedding_dimension != 768`, (b) `NormativeChunkModel.from_domain()` / `to_domain()` lossless round-trip across all fields (including `embedding`, `cross_references`, `valid_until=None` and non-`None`), (c) `from_domain()` raising `EmbeddingDimensionError` when `chunk.embedding is None`, and (d) `scripts/init-db.sql` containing idempotent DDL (`IF NOT EXISTS`), required `CHECK`/`UNIQUE` constraint names, `vector(768)`, `search_vector` (`simple` `tsvector`), and all 5 indexes.
    - **GREEN:** Update `scripts/init-db.sql` with the complete idempotent DDL from `design.md`; implement `PersistenceSettings` in `src/infrastructure/config.py`, `Base` and `NormativeChunkModel` in `src/infrastructure/persistence/postgres/models.py`, and `DatabaseManager` (`session()`, `init_schema()`, `health_check()`, `dispose()`) in `src/infrastructure/persistence/postgres/database.py`.
    - **REFACTOR:** Export `DatabaseManager` and `NormativeChunkModel` in `src/infrastructure/persistence/postgres/__init__.py`; verify strict `mypy` types for SQLAlchemy 2.1 and `pgvector` `Vector(768)`.
  - **Verification:** `uv run pytest tests/unit/test_persistence_config_and_mapping.py` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-06:** Implement `PostgresNormativeRepository` adapter and unit input-validation guards
  - **Files:** `src/infrastructure/persistence/postgres/normative_repository.py`, `src/infrastructure/persistence/postgres/__init__.py`, `tests/unit/test_repository_input_validation.py`
  - **Covers:** `[REQ-06]`, `[REQ-08]`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_repository_input_validation.py` using a spy/failing session factory (fails if any DB session is opened) verifying: `isinstance(repo, NormativeRepository)`; `upsert_chunks([])` returns `[]` without DB I/O; `upsert_chunks` with `embedding=None` raises `EmbeddingDimensionError`; `get_by_id` with blank `tenant_id` raises `TenantIsolationViolationError`; `hybrid_search` rejects blank `tenant_id` (`TenantIsolationViolationError`), blank `query_text` or `limit < 1` (`InvalidQueryError`), and wrong-length/non-finite/bool `query_embedding` (`EmbeddingDimensionError`); `find_by_article_refs` rejects blank `tenant_id`/`norm_name` and returns `[]` on empty or all-blank `article_refs`.
    - **GREEN:** Implement `PostgresNormativeRepository` in `src/infrastructure/persistence/postgres/normative_repository.py` with shared precondition validators, conflict-safe `upsert_chunks` (preserving existing row `id` on `uq_normative_chunks_version` update), parameterized `get_by_id`, single-query RRF (`k=60`) `hybrid_search` using `bindparam("query_embedding", type_=Vector(768))` and `plainto_tsquery('simple', :query_text)`, and parameterized `find_by_article_refs`.
    - **REFACTOR:** Export `PostgresNormativeRepository` in `src/infrastructure/persistence/postgres/__init__.py`, review SQL parameter bindings for zero string interpolation, and verify the full unit suite, `mypy`, and `ruff`.
  - **Verification:** `uv run pytest tests/unit` ; `uv run mypy src` ; `uv run ruff check .`

- [x] **TASK-07:** Implement PostgreSQL 16 + `pgvector` integration tests for isolation, temporal versioning, RRF hybrid search, DB constraints, and idempotent upserts
  - **Files:** `tests/integration/conftest.py`, `tests/integration/test_postgres_normative_repository.py`
  - **Covers:** `[REQ-06]`, `[REQ-07]`, `[REQ-08]`, `[REQ-09]` (`AC-05`, `AC-06`, `AC-07`, `AC-08`, `AC-09`)
  - **TDD Steps:**
    - **RED:** Create `tests/integration/conftest.py` (async `DatabaseManager` fixture using `PersistenceSettings`, running `init_schema()`, verifying `health_check()`, truncating `normative_chunks` per test for isolation, and cleanly skipping if PostgreSQL is unavailable in offline environments) and write `tests/integration/test_postgres_normative_repository.py` covering:
      1. `health_check()` returns `True` and repeated `init_schema()` is idempotent.
      2. **AC-05 (Multi-tenant isolation):** `tenant_a` sees `public_law` + `tenant_a` via `get_by_id`, `hybrid_search`, and `find_by_article_refs`, and NEVER sees `tenant_b` (including direct `get_by_id(tenant_b_chunk.id, "tenant_a")`).
      3. **AC-06 (Temporal versioning):** two versions of `(global, EU AI Act, Art. 6)` coexist (`2025-02-02`..`2026-08-01` and `2026-08-02`..`None`); queries before `2025-02-02`, on `2026-05-01`, and on `2026-08-02` return `[]`, `[v1]`, and `[v2]` respectively.
      4. **AC-07 (Hybrid RRF + cross-references):** semantic query retrieves the closest vector, exact lexical query (`"Annex III"`) boosts the exact match even with uniform embeddings, and `find_by_article_refs` resolves active referenced articles under tenant isolation.
      5. **AC-08 (DB `CHECK` constraints & SQL injection safety):** raw SQL inserts violating `ck_normative_chunks_tenant_source_hierarchy` or `ck_normative_chunks_temporal_bounds` raise `IntegrityError`; SQL-injection-shaped `tenant_id` (`"' OR '1'='1"`) and `query_text` leak zero private rows.
      6. **AC-09 (Idempotent upsert):** upserting the same `(tenant_id, norm_name, article_ref, valid_from)` updates content/embedding in place, preserves row `id`, and keeps row count at `1`.
    - **GREEN:** Run integration tests against PostgreSQL 16 + `pgvector` (`docker-compose.yml` service) and resolve any SQLAlchemy/`asyncpg`/`pgvector` binding edge cases against the real database.
    - **REFACTOR:** Ensure all tests are deterministic, fast, isolated, and pass full `pytest`, `mypy src`, and `ruff check .`.
  - **Verification:** `uv run pytest` ; `uv run mypy src` ; `uv run ruff check .`
