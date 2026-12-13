# Implementation Tasks: Legal Ingestion & Deterministic Pre-Filter (`002-ingestion-and-prefilter`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order. Do not skip verification commands between tasks. Maintain `ADR-0001`–`ADR-0004` invariants throughout.

---

## Phase 1: Domain Layer (`src/domain/`)

- [x] **TASK-01:** Add Sprint 2 domain exceptions and pure canonical reference normalizer
  - **Files:** `src/domain/exceptions.py`, `src/domain/services/reference_canonicalizer.py`, `src/domain/services/__init__.py`, `tests/unit/test_reference_canonicalizer.py`
  - **Covers:** `[REQ-01]`, `AC-01`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_reference_canonicalizer.py` covering `canonicalize_article_ref` for multilingual articles (`"Article 6"`, `"Art. 6"`, `"Artículo 6"` -> `"Art. 6"`), multi-level numeric and lettered sub-clauses (`"Art. 6.1"` -> `"Art. 6(1)"`, `"Article 5(1)(a)"`, `"Art. 5.1.a"`, `"Artículo 5 (1) (a)"` -> `"Art. 5(1)(a)"`, `"Art. 5(1)(a)(i)"`), annexes (`"Anexo III"`, `"annex iii"` -> `"Annex III"`), recitals (`"Considerando 42"` -> `"Recital 42"`), sections/clauses (`"Sección 3.1"` -> `"Section 3.1"`, `"Cláusula 4"` -> `"Clause 4"`), custom policy IDs pass-through (`"POL-01"`), blank/non-string rejection (`InvalidNormativeChunkError`), `canonicalize_cross_references` deduplication + self-reference stripping, and `extract_inline_references` on multilingual legal prose.
    - **GREEN:** Add `LegalDocumentParseError`, `EmbeddingProviderError`, and `RepositoryScanError` to `src/domain/exceptions.py`. Implement pure regex-based `canonicalize_article_ref`, `canonicalize_cross_references`, and `extract_inline_references` in `src/domain/services/reference_canonicalizer.py` and re-export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Pre-compile module-level regexes and verify zero I/O or forbidden imports.
  - **Verification:** `uv run pytest tests/unit/test_reference_canonicalizer.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-02:** Extend `NormativeChunk` with document/section provenance and wire canonicalization into `NormativeChunk` & `CitationVerifier`
  - **Files:** `src/domain/entities/normative_chunk.py`, `src/domain/services/citation_verifier.py`, `tests/unit/test_normative_chunk.py`, `tests/unit/test_audit_finding.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `AC-01`
  - **TDD Steps:**
    - **RED:** Add unit tests verifying optional `source_document` and `section_path` on `NormativeChunk` (default `None`, stripped non-empty strings, blank/non-string raises `InvalidNormativeChunkError`), automatic canonicalization of `article_ref` (including `Art. 5(1)(a)`) and `cross_references` (with self-reference removal), and `verify_finding_citation()` matching canonical equivalents (e.g., finding `"Article 5(1)(a)"` against chunk `"Art. 5(1)(a)"`) while rejecting mismatched IDs/dates/articles.
    - **GREEN:** Update `NormativeChunk` validators and fields (`source_document`, `section_path`) and update `verify_finding_citation()` in `src/domain/services/citation_verifier.py` to compare `canonicalize_article_ref(chunk.article_ref) == canonicalize_article_ref(finding.violated_clause_ref)`.
    - **REFACTOR:** Ensure 100% backward compatibility with all existing Sprint 1 unit tests.
  - **Verification:** `uv run pytest tests/unit/test_normative_chunk.py tests/unit/test_audit_finding.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-03:** Implement parsed legal document domain entities (`ParsedClauseDraft`, `ParsedLegalDocument`)
  - **Files:** `src/domain/entities/legal_document.py`, `src/domain/entities/__init__.py`, `tests/unit/test_legal_document_entities.py`
  - **Covers:** `[REQ-02]`, `AC-02`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_legal_document_entities.py` verifying immutable `ParsedClauseDraft` and `ParsedLegalDocument` models, provenance preservation (`source_document`, `section_path`), canonicalized `article_ref`/`cross_references`, temporal validation (`valid_until >= valid_from`), `source_type`/`hierarchy_level` compatibility, rejection of empty `clauses`, and rejection of duplicate `(article_ref, valid_from)` within a document via `LegalDocumentParseError`.
    - **GREEN:** Implement `ParsedClauseDraft` and `ParsedLegalDocument` in `src/domain/entities/legal_document.py` and re-export in `src/domain/entities/__init__.py`.
    - **REFACTOR:** Reuse shared text/temporal validation helpers cleanly without circular imports.
  - **Verification:** `uv run pytest tests/unit/test_legal_document_entities.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-04:** Implement dedicated pre-filter domain models (`PrefilterSignal`, `PrefilterAssessment`, `UntrustedContext`)
  - **Files:** `src/domain/entities/prefilter.py`, `src/domain/entities/__init__.py`, `tests/unit/test_prefilter_entities.py`
  - **Covers:** `[REQ-06]`, `[REQ-07]`, `[REQ-08]`, `[REQ-09]`, `AC-08`, `AC-09`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_prefilter_entities.py` verifying immutability (`frozen=True`, `extra="forbid"`), line-number `>= 1` constraints, `EnvKeyEntry` rejecting any extra secret/value field, `UntrustedContext` isolation (`readme_excerpt`, `manifest_free_text`, `module_docstrings`), `RepositoryScanSnapshot`, `PrefilterSignal`, and `PrefilterAssessment` JSON serialization and explicit type decoupling from `AuditFinding`.
    - **GREEN:** Implement all pre-filter enums (`SignalCategory`, `SignalSource`, `ScanWarningCode`) and Pydantic v2 models in `src/domain/entities/prefilter.py` and re-export in `src/domain/entities/__init__.py`.
    - **REFACTOR:** Ensure clean field validators and zero references to `AuditFinding`.
  - **Verification:** `uv run pytest tests/unit/test_prefilter_entities.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-05:** Implement pure pre-filter rule evaluator (`evaluate_prefilter_snapshot`)
  - **Files:** `src/domain/services/prefilter_evaluator.py`, `src/domain/services/__init__.py`, `tests/unit/test_prefilter_evaluator.py`
  - **Covers:** `[REQ-09]`, `AC-09`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_prefilter_evaluator.py` covering: (1) clean utility snapshot -> `requires_llm_audit=False`, `needs_human_review=False`; (2) biometric/CV/ML/LLM imports, manifests, and `.env.example` keys -> categorized `PrefilterSignal`s and regulatory tags; (3) Shadow AI detection when provider is absent from allowlist, when `ai-manifest.yaml` approves `"gemini"` but `"openai"` is used, and tenant allowlist precedence overriding repo self-approval; (4) missing/insufficient intent context (`manifest_intent=None` and short/empty README) -> `needs_human_review=True`; (5) dynamic imports (`__import__`, `importlib.import_module`) -> `DYNAMIC_IMPORT` signal + `needs_human_review=True`; (6) `MALFORMED_MANIFEST` / `UNSAFE_YAML` warnings alongside AI signals -> `needs_human_review=True`.
    - **GREEN:** Implement deterministic rule tables and `evaluate_prefilter_snapshot()` in `src/domain/services/prefilter_evaluator.py` returning `PrefilterAssessment`, and re-export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Keep rule maps cleanly factored and deduplicate emitted signals/tags deterministically.
  - **Verification:** `uv run pytest tests/unit/test_prefilter_evaluator.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-06:** Define Sprint 2 domain ports (`EmbeddingProvider`, `LegalDocumentParser`, `RepositoryScanner`) and expand domain purity guard
  - **Files:** `src/domain/ports/embedding_provider.py`, `src/domain/ports/legal_document_parser.py`, `src/domain/ports/repository_scanner.py`, `src/domain/ports/__init__.py`, `tests/unit/test_sprint2_ports.py`, `tests/unit/test_domain_purity.py`
  - **Covers:** `[REQ-02]`, `[REQ-04]`, `[REQ-06]`, `[REQ-11]`, `AC-10`
  - **TDD Steps:**
    - **RED:** Write protocol conformance tests in `tests/unit/test_sprint2_ports.py` using in-memory stub implementations for `EmbeddingProvider`, `LegalDocumentParser`, and `RepositoryScanner`, and expand `FORBIDDEN_DOMAIN_IMPORTS` in `tests/unit/test_domain_purity.py` with `sys`, `subprocess`, `pathlib`, `yaml`, `httpx`, `tenacity`, and `shutil`.
    - **GREEN:** Implement the three `@runtime_checkable` `Protocol` interfaces in `src/domain/ports/` (using pure `str` paths, never `pathlib.Path`) and re-export in `src/domain/ports/__init__.py`.
    - **REFACTOR:** Verify all `src/domain/` modules pass AST purity inspection and strict `mypy`.
  - **Verification:** `uv run pytest tests/unit/test_sprint2_ports.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: Application Layer (`src/application/`)

- [x] **TASK-07:** Implement ingestion DTOs and `IngestLegalDocumentsUseCase`
  - **Files:** `src/application/dtos/__init__.py`, `src/application/dtos/ingestion.py`, `src/application/use_cases/__init__.py`, `src/application/use_cases/ingest_legal_documents.py`, `tests/unit/test_ingest_legal_documents_use_case.py`
  - **Covers:** `[REQ-05]`, `AC-04`, `AC-05`
  - **TDD Steps:**
    - **RED:** Write unit tests using fake `LegalDocumentParser`, `EmbeddingProvider`, and `NormativeRepository` covering: (1) public law ingestion binds `tenant_id="global"` and rejects private tenant override (`TenantIsolationViolationError`); (2) internal policy ingestion requires non-empty non-`"global"` `tenant_id` (rejects `""`, `None`, `"global"`, `"GLOBAL"`); (3) preserves `source_document` and `section_path` on persisted `NormativeChunk`s and passes enriched `norm_name | article_ref | section_path\ncontent` text to `embed_texts`; (4) fails fast BEFORE calling `embed_texts` on domain validation errors; (5) rejects bad vector count/dimension (`EmbeddingDimensionError`) before `upsert_chunks`; (6) returns accurate `IngestLegalDocumentsResult`.
    - **GREEN:** Create `IngestLegalDocumentsRequest`, `IngestLegalDocumentsResult`, and `RunPrefilterScanRequest` in `src/application/dtos/ingestion.py` and implement `IngestLegalDocumentsUseCase` in `src/application/use_cases/ingest_legal_documents.py`.
    - **REFACTOR:** Verify `src/application/` imports ONLY from `src/domain/` and Python stdlib.
  - **Verification:** `uv run pytest tests/unit/test_ingest_legal_documents_use_case.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Implement `RunPrefilterScanUseCase`
  - **Files:** `src/application/use_cases/run_prefilter_scan.py`, `src/application/use_cases/__init__.py`, `tests/unit/test_run_prefilter_scan_use_case.py`
  - **Covers:** `[REQ-10]`, `AC-09`
  - **TDD Steps:**
    - **RED:** Write unit tests with a fake `RepositoryScanner` verifying that `RunPrefilterScanUseCase.execute()` invokes `scanner.scan(request.repository_path)`, forwards `request.tenant_approved_providers` into `evaluate_prefilter_snapshot()`, and returns a JSON-serializable `PrefilterAssessment`.
    - **GREEN:** Implement `RunPrefilterScanUseCase` in `src/application/use_cases/run_prefilter_scan.py` and export in `src/application/use_cases/__init__.py`.
    - **REFACTOR:** Ensure minimal orchestration with strict typing and clean docstrings.
  - **Verification:** `uv run pytest tests/unit/test_run_prefilter_scan_use_case.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Infrastructure Layer (`src/infrastructure/`, `scripts/`, `data/`, `pyproject.toml`)

- [x] **TASK-09:** Add Sprint 2 dependencies and upgrade PostgreSQL provenance schema & repository canonical lookup
  - **Files:** `pyproject.toml`, `scripts/init-db.sql`, `src/infrastructure/persistence/postgres/models.py`, `src/infrastructure/persistence/postgres/normative_repository.py`, `tests/unit/test_persistence_config_and_mapping.py`, `tests/unit/test_repository_input_validation.py`
  - **Covers:** `[REQ-01]`, `[REQ-05]`, `[REQ-11]`, `AC-04`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_persistence_config_and_mapping.py` verifying ORM round-trip mapping (`from_domain` / `to_domain`) for `source_document` and `section_path`, verifying `scripts/init-db.sql` declares `source_document TEXT NULL`, `section_path TEXT NULL`, and idempotent `ALTER TABLE normative_chunks ADD COLUMN IF NOT EXISTS` statements, and verifying `find_by_article_refs` canonicalizes multilingual input refs (e.g., `"Anexo III"` -> `"Annex III"`, `"Article 5.1.a"` -> `"Art. 5(1)(a)"`).
    - **GREEN:** Add `pyyaml>=6.0.2`, `httpx>=0.27.0`, and dev dependency `types-PyYAML>=6.0.12` to `pyproject.toml` and sync with `uv sync --extra dev`. Update `scripts/init-db.sql`, `NormativeChunkModel`, and `PostgresNormativeRepository` (`upsert_chunks` + `find_by_article_refs`).
    - **REFACTOR:** Ensure all Sprint 1 unit tests continue passing cleanly.
  - **Verification:** `uv run pytest tests/unit/test_persistence_config_and_mapping.py tests/unit/test_repository_input_validation.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-10:** Implement `YamlLegalDocumentParser` and curated MVP legal seed corpus
  - **Files:** `src/infrastructure/ingestion/__init__.py`, `src/infrastructure/ingestion/yaml_legal_parser.py`, `data/legal_corpus/public/eu_ai_act_2024_1689.yaml`, `data/legal_corpus/public/gdpr_2016_679.yaml`, `data/legal_corpus/public/aepd_ai_guidelines.yaml`, `data/legal_corpus/templates/internal_ai_policy_sample.yaml`, `tests/unit/test_yaml_legal_parser.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `AC-02`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_yaml_legal_parser.py` covering single-file and directory parsing via `yaml.safe_load`, clause-level `valid_from`/`valid_until` overrides over document defaults, preservation of `source_document` and `section_path`, merging explicit + inline `cross_references` via `canonicalize_cross_references`, full verification of the curated MVP seed corpus (all 4 EU AI Act staggered waves: `2025-02-02`, `2025-08-02`, `2026-08-02`, `2027-08-02`, including `Art. 5(1)(a)` and `Art. 6(2)` -> `Annex III`; GDPR `2018-05-25`; AEPD `hierarchy_level=3`; simulated internal policy `hierarchy_level=4` with superseded `valid_until`), and loud failure (`LegalDocumentParseError`) on missing metadata, bad dates, `valid_until < valid_from`, empty clauses, duplicate `(article_ref, valid_from)`, or unsafe YAML tags.
    - **GREEN:** Implement `YamlLegalDocumentParser` (using `asyncio.to_thread` + `yaml.safe_load`) and author the four curated YAML seed corpus files under `data/legal_corpus/`.
    - **REFACTOR:** Normalize `source_document` paths to POSIX format deterministically across Windows/Linux.
  - **Verification:** `uv run pytest tests/unit/test_yaml_legal_parser.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-11:** Implement `EmbeddingSettings`, `GeminiEmbeddingProvider` (aligned with `langchain-google-genai` 4.x), `OllamaEmbeddingProvider`, and provider factory
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/llm/gemini_embeddings.py`, `src/infrastructure/llm/ollama_embeddings.py`, `src/infrastructure/llm/factory.py`, `src/infrastructure/llm/__init__.py`, `tests/unit/test_embedding_providers.py`
  - **Covers:** `[REQ-04]`, `AC-03`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_embedding_providers.py` using stub/mocked `GoogleGenerativeAIEmbeddings` clients and `httpx.MockTransport` covering: (1) `GeminiEmbeddingProvider` initializes `GoogleGenerativeAIEmbeddings` with `model="gemini-embedding-001"`, `api_key=SecretStr(...)`, and `output_dimensionality=768`, calls `aembed_documents(..., batch_size=..., task_type="RETRIEVAL_DOCUMENT", output_dimensionality=768)` and `aembed_query(..., task_type="RETRIEVAL_QUERY", output_dimensionality=768)`; (2) retries transient provider errors via `tenacity` and succeeds on retry without retrying `EmbeddingDimensionError`; (3) raises `EmbeddingDimensionError` on 3072-dim vector, `NaN`, or batch-length mismatch; (4) fails fast with `EmbeddingProviderError` when `GOOGLE_API_KEY` is missing without leaking secrets; (5) `OllamaEmbeddingProvider` calls `/api/embed`, retries transient HTTP errors, and validates 768 dims; (6) `create_embedding_provider()` selects Gemini vs Ollama cleanly.
    - **GREEN:** Add `EmbeddingSettings` to `src/infrastructure/config.py`, implement `GeminiEmbeddingProvider` (wrapping `langchain_google_genai.GoogleGenerativeAIEmbeddings` with optional client injection for testability), `OllamaEmbeddingProvider`, and `create_embedding_provider` in `src/infrastructure/llm/`.
    - **REFACTOR:** Ensure error messages redact credentials and `mypy --strict` passes with zero `Any` leaks.
  - **Verification:** `uv run pytest tests/unit/test_embedding_providers.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-12:** Implement hardened `LocalRepositoryScanner` (AST, directory exclusions, symlink guard, manifests, `.env.example`, `yaml.safe_load`, `UntrustedContext`)
  - **Files:** `src/infrastructure/scanners/python_repository_scanner.py`, `src/infrastructure/scanners/__init__.py`, `tests/unit/test_repository_scanner.py`
  - **Covers:** `[REQ-06]`, `[REQ-07]`, `[REQ-08]`, `AC-06`, `AC-07`, `AC-08`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_repository_scanner.py` using `tmp_path` fixtures covering: (1) zero code execution (side-effect `.py` module never runs); (2) pruning `DEFAULT_EXCLUDED_DIRS` (`.venv`, `venv`, `__pycache__`, `.git`, `node_modules`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `dist`, `build`) so files inside them are never scanned; (3) symlink escaping repository root emits `SYMLINK_OUTSIDE_ROOT` warning and is never read; (4) oversized file emits `FILE_TOO_LARGE`; (5) `SyntaxError` and bad UTF-8 emit `SYNTAX_ERROR` / `DECODE_ERROR` without aborting scan; (6) accurate extraction of static imports, `__import__` / `importlib.import_module`, SDK calls, and module docstrings; (7) `pyproject.toml` + `requirements.txt` dependency extraction; (8) `.env.example` extracts ONLY key names (never values) and real `.env` / `.env.local` / `.env.production` are never opened or leaked; (9) `ai-manifest.yaml` parsed via `yaml.safe_load()` safely rejects `!!python/object/apply:...` with `UNSAFE_YAML` warning, and all `README.md` / manifest free text / docstrings are isolated strictly inside `UntrustedContext`.
    - **GREEN:** Implement `LocalRepositoryScanner` and `DEFAULT_EXCLUDED_DIRS` in `src/infrastructure/scanners/python_repository_scanner.py` (using `asyncio.to_thread`, `os.walk(..., followlinks=False)`, `ast.parse`, `tomllib`, and `yaml.safe_load`).
    - **REFACTOR:** Normalize all emitted `source_file` paths to relative POSIX format and verify Windows/symlink edge-case handling cleanly.
  - **Verification:** `uv run pytest tests/unit/test_repository_scanner.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-13:** Implement thin CLI entrypoints for ingestion and pre-filter scanning
  - **Files:** `src/infrastructure/entrypoints/cli/ingest.py`, `src/infrastructure/entrypoints/cli/prefilter.py`, `src/infrastructure/entrypoints/cli/__init__.py`, `tests/unit/test_cli_entrypoints.py`
  - **Covers:** `[REQ-05]`, `[REQ-10]`, `AC-04`, `AC-09`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_cli_entrypoints.py` covering CLI argument parsing, stdout JSON schema for `prefilter` (`PrefilterAssessment`) and `ingest` (`IngestLegalDocumentsResult` with mocked DB/provider), repeatable `--approved-provider` flag forwarding, and non-zero exit codes on invalid repository path or tenant violation.
    - **GREEN:** Implement `src/infrastructure/entrypoints/cli/ingest.py` and `src/infrastructure/entrypoints/cli/prefilter.py` using `argparse` and `asyncio.run()`.
    - **REFACTOR:** Keep CLI modules thin wiring-only adapters with clean resource cleanup (`await db.dispose()`).
  - **Verification:** `uv run pytest tests/unit/test_cli_entrypoints.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 4: Integration Tests & Full Quality Gate (`tests/integration/`, `tests/unit/`)

- [x] **TASK-14:** Add end-to-end PostgreSQL ingestion + pre-filter integration tests and run full verification suite
  - **Files:** `tests/integration/test_ingestion_pipeline_postgres.py`, `tests/unit/test_prefilter_end_to_end.py`
  - **Covers:** `[REQ-01]`–`[REQ-11]`, `AC-01`–`AC-10`
  - **TDD Steps:**
    - **RED:** Write: (1) `tests/unit/test_prefilter_end_to_end.py` testing all four synthetic repositories from `AC-09` end-to-end through `LocalRepositoryScanner` + `RunPrefilterScanUseCase` (zero-signal clean repo, missing-context biometric repo, Shadow AI vs approved Gemini repo, `__import__` obfuscation repo); (2) `tests/integration/test_ingestion_pipeline_postgres.py` testing real `YamlLegalDocumentParser` + deterministic 768-dim fake `EmbeddingProvider` + `PostgresNormativeRepository` against PostgreSQL/`pgvector`: double ingestion idempotency (zero duplicate rows), preservation of `source_document` and `section_path`, canonical cross-reference lookup `find_by_article_refs(..., article_refs=["Anexo III"], as_of_date=date(2026, 8, 2))` resolving `Annex III` while excluding `Art. 6(1)` (`2027-08-02`) until `2027-08-02`, and multi-tenant isolation of `internal_ai_policy_sample.yaml` across `acme_corp` vs `other_corp` (leaving `public_law` untouched).
    - **GREEN:** Fix any subtle schema/mapping/integration edge cases discovered by the end-to-end tests.
    - **REFACTOR:** Run the full static and test verification suite cleanly across the entire repository.
  - **Verification:** `uv run pytest tests/unit`; `uv run pytest tests/integration` (when PostgreSQL container is running); `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-15:** Add on-demand E2E retrieval and CLI subprocess test suite (`@pytest.mark.e2e`, excluded by default)
  - **Files:** `pyproject.toml`, `tests/e2e/test_rag_retrieval_e2e.py`, `tests/e2e/test_cli_e2e.py`
  - **Covers:** `[REQ-03]`, `[REQ-04]`, `[REQ-05]`, `[REQ-10]`, `AC-03`, `AC-04`, `AC-05`, `AC-09`
  - **TDD Steps:**
    - **RED:** Add `addopts = "-m 'not e2e'"` and `e2e` marker in `pyproject.toml`, then create `tests/e2e/test_rag_retrieval_e2e.py` (real seed corpus ingestion + RRF Top-3 recall, temporal cutoff, multi-tenant isolation, `verify_finding_citation`, skipping cleanly if provider/DB unavailable) and `tests/e2e/test_cli_e2e.py` (subprocess CLI prefilter JSON validation).
    - **GREEN:** Ensure all E2E assertions pass or skip cleanly when live provider/DB is absent.
    - **REFACTOR:** Confirm `ruff check .`, `mypy src`, default `pytest` (`e2e` deselected), and `pytest -m e2e -v` all succeed.
  - **Verification:** `uv run ruff check .`; `uv run mypy src`; `uv run pytest`; `uv run pytest -m e2e -v`
