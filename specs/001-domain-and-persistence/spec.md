# Feature Specification: 001-domain-and-persistence

## 1. Context & Goal

ClauseCheck is a law-agnostic, multi-tenant **Compliance-as-Code Copilot** built under Clean / Hexagonal Architecture and Spec-Driven Development. As established in `specs/000-master-spec.md` (§4, §5, §6 — Sprint 1) and `.agent/rules/00-sdd-orchestrator.md` (§1), Sprint 1 lays the architectural and persistence foundation for the entire platform.

**Goal:** Deliver the pure domain layer (`NormativeChunk`, `AuditFinding`, typed domain errors, citation-verification domain rule, and the `NormativeRepository` port), the hexagonal project layout with verified static/test tooling, and the PostgreSQL 16 + `pgvector` schema and async persistence adapter enforcing strict multi-tenant isolation and temporal norm validity.

---

## 2. Scope & Non-Goals

### In Scope
- Hexagonal Python package structure (`src/domain/`, `src/application/`, `src/infrastructure/`, `tests/unit/`, `tests/integration/`) with clean import resolution and working `uv` checks (`uv run mypy src`, `uv run ruff check .`, `uv run pytest`), plus English-only developer artifacts and configuration comments.
- Pure domain entities, enumerations, value invariants, citation-verification domain logic, and typed domain exceptions (`NormativeChunk`, `AuditFinding`).
- Asynchronous `NormativeRepository` port in `src/domain/ports/` for tenant-isolated, temporally filtered storage, hybrid search (semantic vector + lexical), and cross-reference resolution.
- PostgreSQL 16 + `pgvector` schema (idempotent initialization with DB-level `CHECK` and uniqueness constraints plus search indexes) and an async persistence adapter implementing `NormativeRepository`.
- Infrastructure configuration and async session/engine lifecycle management outside `src/domain/`.
- Unit tests (including an automated AST-based domain purity test) and PostgreSQL integration tests covering all acceptance criteria.

### Non-Goals (Out of Scope for Sprint 1)
- Legal document parsing/ingestion pipelines (EU AI Act, GDPR, AEPD) and deterministic Python AST / manifest scanners (Sprint 2).
- LLM or embedding provider adapters, LangGraph workflows, OWASP nonce-XML prompt wrappers, and FastAPI HTTP endpoints (Sprint 3).
- `FastMCP` server, Model Card / Transparency Notice generators, SARIF export, and GitHub Actions CI/CD integration (Sprint 4).
- Ragas evaluation suite, LangSmith/Sentry telemetry, and cloud deployment (Sprint 5).

---

## 3. Functional Requirements

### `[REQ-01]` Hexagonal Package & Tooling Readiness
- The repository MUST organize Python source packages under `src/domain/` (`entities`, `ports`, `services`), `src/application/`, and `src/infrastructure/` (`persistence`, `entrypoints`, `llm`, `scanners`), with tests under `tests/unit/` and `tests/integration/`.
- Package metadata and module resolution MUST allow `uv run mypy src`, `uv run ruff check .`, and `uv run pytest` to discover and run against `src/` and `tests/` without manual `PYTHONPATH` workarounds.
- All source code, docstrings, comments, tests, specifications, and developer configuration metadata/comments MUST be written in English.

### `[REQ-02]` `NormativeChunk` Entity Contract
The domain layer MUST define a pure `NormativeChunk` entity with the following fields and invariants:
- `id: UUID`
- `tenant_id: str` — trimmed, non-empty string.
- `source_type: "public_law" | "internal_policy"`
- `hierarchy_level: int` — integer in `{1, 2, 3, 4}` (`1` = EU Regulation, `2` = National Law, `3` = Official Guideline, `4` = Internal Policy).
- `norm_name: str` — trimmed, non-empty string.
- `article_ref: str` — trimmed, non-empty string.
- `valid_from: date`
- `valid_until: date | None`
- `cross_references: list[str]` — defaults to empty list; entries MUST be stripped, non-empty, and deduplicated while preserving order.
- `content: str` — trimmed, non-empty string.
- `embedding: list[float] | None` — defaults to `None` in pure domain construction; when provided, MUST contain pure Python floats with exact length `768`, and every element MUST be finite (reject `NaN`, `+Inf`, `-Inf`).
- Violations of any field invariant MUST raise a typed domain validation error.

### `[REQ-03]` Tenant-Source & Normative Hierarchy Invariants
`NormativeChunk` MUST enforce strict coupling between `source_type`, `tenant_id`, and `hierarchy_level`:
- When `source_type == "public_law"`:
  - `tenant_id` MUST equal `"global"`.
  - `hierarchy_level` MUST be in `{1, 2, 3}`.
- When `source_type == "internal_policy"`:
  - `tenant_id` MUST be non-empty and MUST NOT equal `"global"` (comparison case-insensitive after trimming).
  - `hierarchy_level` MUST equal `4`.
- Any invalid combination MUST raise a typed domain validation error.

### `[REQ-04]` Temporal Validity Invariants & Behavior
- Whenever `valid_until` is not `None`, `valid_until >= valid_from` MUST hold; otherwise a typed temporal validity domain error MUST be raised.
- `NormativeChunk` MUST expose `is_active_on(as_of: date) -> bool` returning `True` if and only if `valid_from <= as_of` and (`valid_until is None` or `as_of <= valid_until`) (inclusive boundaries on both ends).

### `[REQ-05]` `AuditFinding` Entity & Reconciled Traceability Contract
To satisfy both `specs/000-master-spec.md` (§4) and `.agent/rules/00-sdd-orchestrator.md` (§1), the domain layer MUST define a canonical `AuditFinding` entity and deterministic verification behavior:
- Fields:
  - `risk_level: "UNACCEPTABLE" | "HIGH" | "LIMITED" | "MINIMAL"`
  - `source_file: str` — trimmed, non-empty string.
  - `line_number: int | None` — when provided, MUST be `>= 1`.
  - `evidence: str` — trimmed, non-empty string.
  - `violated_clause_ref: str` — trimmed, non-empty string (corresponds to `NormativeChunk.article_ref`).
  - `chunk_id: UUID | None` — identifier of the grounding `NormativeChunk`.
  - `version_date: date | None` — `valid_from` date of the grounding `NormativeChunk`.
  - `explanation: str` — trimmed, non-empty string.
  - `required_artifact: str | None` — trimmed, non-empty when provided.
  - `needs_human_review: bool`
  - `citation_verified: bool`
- **Grounding Invariant:** If `citation_verified` is `True`, both `chunk_id` and `version_date` MUST be non-null; constructing an `AuditFinding` with `citation_verified=True` while `chunk_id is None` or `version_date is None` MUST raise `UnverifiedCitationError`.
- **Deterministic Citation Verification:** A pure domain service/operation accepting a candidate `AuditFinding` and the sequence of retrieved `NormativeChunk` instances MUST verify that a chunk in the retrieved sequence matches all three grounding keys:
  1. `chunk.id == finding.chunk_id`
  2. `chunk.article_ref == finding.violated_clause_ref`
  3. `chunk.valid_from == finding.version_date`
  - On match, it returns an `AuditFinding` with `citation_verified=True`.
  - On no match (including empty retrieved chunks or any key mismatch), it MUST raise `UnverifiedCitationError`.

### `[REQ-06]` Asynchronous `NormativeRepository` Domain Port
The domain layer (`src/domain/ports/`) MUST define an asynchronous `NormativeRepository` port using only standard library and domain types (zero persistence-library imports or types):
- `upsert_chunks(chunks: Sequence[NormativeChunk]) -> list[UUID]`
  - Persists or updates chunks idempotently keyed by `(tenant_id, norm_name, article_ref, valid_from)`.
  - MUST validate every chunk before persistence and raise a typed domain error if any chunk has `embedding is None` or invalid vector dimensionality/values.
- `get_by_id(chunk_id: UUID, tenant_id: str) -> NormativeChunk | None`
  - Returns the matching `NormativeChunk` only if visible to `tenant_id`; returns `None` if absent or owned by another tenant's `internal_policy`.
- `hybrid_search(tenant_id: str, query_text: str, query_embedding: Sequence[float], as_of_date: date, limit: int = 10) -> list[NormativeChunk]`
  - Retrieves active chunks visible to `tenant_id` on `as_of_date`, combining semantic vector similarity and lexical text matching, ordered by relevance with deterministic tie-breaking (`hierarchy_level ASC`, `valid_from DESC`).
- `find_by_article_refs(tenant_id: str, norm_name: str, article_refs: Sequence[str], as_of_date: date) -> list[NormativeChunk]`
  - Resolves cross-referenced articles for `norm_name` active on `as_of_date` and visible to `tenant_id`.
- **Port Input Validation:** All read/search methods MUST require a non-empty, non-blank `tenant_id` and raise a typed domain validation error before querying if invalid. `hybrid_search` MUST additionally reject empty `query_text`, `limit < 1`, or `query_embedding` whose length is not `768` or contains non-finite floats. `find_by_article_refs` MUST reject an empty `norm_name` and return `[]` cleanly when `article_refs` is empty.

### `[REQ-07]` Persistent Schema & Database-Level Constraints
The PostgreSQL 16 + `pgvector` schema for `normative_chunks` MUST be idempotent (`IF NOT EXISTS`) and enforce:
- `vector` extension enabled and `embedding` stored as a `768`-dimensional `NOT NULL` vector column.
- Database-level `CHECK` constraints mirroring `[REQ-03]` and `[REQ-04]`:
  - `source_type IN ('public_law', 'internal_policy')`
  - `hierarchy_level BETWEEN 1 AND 4`
  - `(source_type = 'public_law' AND tenant_id = 'global' AND hierarchy_level IN (1, 2, 3)) OR (source_type = 'internal_policy' AND btrim(tenant_id) <> '' AND lower(btrim(tenant_id)) <> 'global' AND hierarchy_level = 4)`
  - `valid_until IS NULL OR valid_until >= valid_from`
- Version-aware unique constraint on `(tenant_id, norm_name, article_ref, valid_from)` so multiple staggered temporal versions of the same article can coexist without collision.
- Search and filtering indexes supporting:
  - Vector similarity over `embedding`
  - Lexical full-text search over chunk content and article metadata
  - Array/element lookups over `cross_references`
  - Tenant and temporal filtering (`tenant_id`, `source_type`, `valid_from`, `valid_until`).

### `[REQ-08]` Multi-Tenant Isolation & Temporal Filtering in Persistence Adapter
The PostgreSQL persistence adapter implementing `NormativeRepository` MUST enforce:
- **Tenant Isolation:** Every read, hybrid search, and cross-reference query MUST apply `(tenant_id = :tenant_id OR source_type = 'public_law')`.
- **Temporal Filtering:** Every temporal query (`hybrid_search`, `find_by_article_refs`) MUST apply `valid_from <= :as_of_date AND (valid_until IS NULL OR valid_until >= :as_of_date)`.
- **Parameterized Execution:** All SQL statements MUST use strictly bound parameters; string interpolation of user or tenant inputs into SQL is forbidden.
- **Hybrid Scoring:** `hybrid_search` MUST combine semantic vector similarity with lexical full-text matching so both conceptual queries and exact legal clause references (e.g., `"Annex III"`, `"Article 6"`) surface relevant active chunks.

### `[REQ-09]` Async Persistence Settings & Lifecycle
- Infrastructure configuration (outside `src/domain/`) MUST load database connection URL and embedding dimension (`768`) from typed settings/environment variables without mutating or coupling `src/domain/`.
- Async database engine/session management MUST support clean resource disposal and explicit connectivity/`pgvector` readiness verification.

### `[REQ-10]` Automated Architectural Purity Enforcement
- An automated unit test MUST inspect the Python AST of every `.py` module under `src/domain/` and fail immediately if any module imports (directly or via `from ... import ...`) forbidden packages or I/O/config dependencies: `fastapi`, `langchain`, `langgraph`, `sqlalchemy`, `asyncpg`, `pgvector`, `pydantic_settings`, `os`, or `dotenv`.

---

## 4. Security & Compliance Invariants

1. **Multi-Tenant Data Isolation & Anti-Spoofing:** All repository queries MUST filter `(tenant_id = :tenant_id OR source_type = 'public_law')`. Both domain validation (`[REQ-03]`) and database `CHECK` constraints (`[REQ-07]`) prevent an `internal_policy` record from claiming `tenant_id = 'global'` or an untrusted `public_law` record from scoping to a private tenant.
2. **Deterministic Citation Grounding:** No `AuditFinding` may claim `citation_verified=True` without explicit `chunk_id`, `violated_clause_ref`, and `version_date` verified deterministically against the turn's retrieved `NormativeChunk` set (`[REQ-05]`).
3. **Temporal Norm Validity:** Regulatory chunks enforce staggered enforcement windows (`valid_from <= as_of_date <= valid_until`) with inclusive bounds and version-aware uniqueness (`[REQ-04]`, `[REQ-07]`, `[REQ-08]`).
4. **Domain Purity:** `src/domain/` uses only Python standard library (excluding I/O and `os.environ`) and pure `pydantic`, verified automatically in CI/pytest via AST inspection (`[REQ-10]`).
5. **Injection Safety Boundary:** All persistence operations in Sprint 1 use strictly parameterized queries (`[REQ-08]`). OWASP GenAI LLM Top 10 random-nonce XML delimiters apply at LLM boundaries introduced in Sprint 3.

---

## 5. Acceptance Criteria (Given / When / Then)

- **AC-01 (`[REQ-01]`, `[REQ-10]` — Tooling & Domain Purity):**
  - **Given** the repository packages under `src/` and `tests/`
  - **When** `uv run pytest tests/unit`, `uv run mypy src`, and `uv run ruff check .` execute
  - **Then** all checks succeed with zero errors, and the AST purity test confirms zero forbidden imports anywhere under `src/domain/`.

- **AC-02 (`[REQ-02]`, `[REQ-03]` — Tenant, Source & Hierarchy Validation):**
  - **Given** `NormativeChunk` construction inputs
  - **When** a `public_law` chunk is constructed with `tenant_id != "global"` or `hierarchy_level == 4`, OR an `internal_policy` chunk is constructed with `tenant_id == "global"`, blank `tenant_id`, or `hierarchy_level in {1, 2, 3}`
  - **Then** a typed domain validation error is raised, whereas valid `public_law` (`tenant_id="global"`, levels `1..3`) and `internal_policy` (non-global `tenant_id`, level `4`) chunks succeed.

- **AC-03 (`[REQ-02]`, `[REQ-04]` — Embedding & Temporal Boundary Rules):**
  - **Given** a `NormativeChunk` with an embedding of length `!= 768` or non-finite values (`NaN`/`Inf`), OR with `valid_until < valid_from`
  - **When** the chunk is instantiated
  - **Then** a typed domain error is raised; and for valid chunks, `is_active_on(as_of)` returns `True` on `valid_from` and `valid_until` (inclusive) and when `valid_until is None` for `as_of >= valid_from`, and `False` outside those bounds.

- **AC-04 (`[REQ-05]` — Reconciled `AuditFinding` & Deterministic Citation Verification):**
  - **Given** a candidate `AuditFinding` and a list of retrieved `NormativeChunk` records
  - **When** `AuditFinding` is constructed with `citation_verified=True` while `chunk_id is None` or `version_date is None`, OR the domain verifier checks a finding whose `(chunk_id, violated_clause_ref, version_date)` does not match any retrieved chunk
  - **Then** `UnverifiedCitationError` is raised; when all three keys match a retrieved chunk, the verifier returns a finding with `citation_verified=True`.

- **AC-05 (`[REQ-06]`, `[REQ-08]` — Multi-Tenant Isolation in Persistence):**
  - **Given** persisted chunks for `public_law` (`tenant_id="global"`), `tenant_a` (`internal_policy`), and `tenant_b` (`internal_policy`)
  - **When** `get_by_id`, `hybrid_search`, and `find_by_article_refs` are called with `tenant_id="tenant_a"`
  - **Then** results include matching `public_law` and `tenant_a` chunks and NEVER return any `tenant_b` chunk (including when querying `get_by_id` directly with `tenant_b`'s chunk UUID).

- **AC-06 (`[REQ-06]`, `[REQ-07]`, `[REQ-08]` — Temporal Versioning & Filtering):**
  - **Given** two versions of the same `(tenant_id="global", norm_name="EU AI Act", article_ref="Art. 6")`: v1 (`2025-02-02` to `2026-08-01`) and v2 (`2026-08-02` to `None`)
  - **When** both are upserted and queried via `hybrid_search` and `find_by_article_refs` with `as_of_date` set before `2025-02-02`, on `2026-05-01`, and on `2026-08-02`
  - **Then** both rows coexist in PostgreSQL, the pre-effective query returns neither, `2026-05-01` returns only v1, and `2026-08-02` returns only v2.

- **AC-07 (`[REQ-06]`, `[REQ-08]` — Hybrid Search & Cross-Reference Resolution):**
  - **Given** active `NormativeChunk` records containing distinct semantic embeddings and exact legal identifiers (e.g., `"Annex III"`, `"Art. 50"`)
  - **When** `hybrid_search` executes with a conceptual or exact-term query and `find_by_article_refs` executes with referenced article strings
  - **Then** `hybrid_search` retrieves relevant active chunks combining vector and lexical signals, and `find_by_article_refs` returns the active matching target chunks under tenant isolation.

- **AC-08 (`[REQ-07]`, `[REQ-08]` — DB Constraints & Parameterization):**
  - **Given** the initialized PostgreSQL `normative_chunks` table
  - **When** a direct SQL insert attempts to bypass the application layer with `source_type='internal_policy'` and `tenant_id='global'`, or `valid_until < valid_from`, OR a repository query receives SQL-injection-shaped `tenant_id` / `query_text` inputs
  - **Then** PostgreSQL rejects the invalid insert via `CHECK` constraints, and parameterized repository queries execute safely with zero cross-tenant leakage.

- **AC-09 (`[REQ-06]`, `[REQ-07]`, `[REQ-09]` — Idempotent Upsert & Input Guards):**
  - **Given** an existing `NormativeChunk` in PostgreSQL
  - **When** `upsert_chunks` is called again with the same `(tenant_id, norm_name, article_ref, valid_from)` and updated content/embedding
  - **Then** the existing record is updated in place without creating duplicate rows; and calling repository methods with invalid inputs (`tenant_id=""`, `limit=0`, wrong embedding dimension, or `embedding=None` on upsert) raises a typed domain error before executing SQL.
