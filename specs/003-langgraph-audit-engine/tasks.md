# Implementation Tasks: LangGraph Audit Engine & OWASP Guardrails (`003-langgraph-audit-engine`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order. Do not skip verification commands between tasks. Maintain `ADR-0001`–`ADR-0004` (and authorized `ADR-0005`) invariants throughout.

---

## Phase 1: Domain Layer (`src/domain/`)

- [x] **TASK-01:** Add Sprint 3 domain exceptions, zero-trust `validate_tenant_id`, and immutable audit domain entities
  - **Files:** `src/domain/exceptions.py`, `src/domain/entities/audit.py`, `src/domain/entities/__init__.py`, `tests/unit/test_audit_entities.py`
  - **Covers:** `[REQ-01]`, `[REQ-07]`, `[REQ-10]`, `[REQ-11]`, `[REQ-12]`, `AC-07`, `AC-09`, `AC-10`, `AC-11`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_audit_entities.py` covering: (1) `LLMProviderError`, `AuditEngineError`, and `PromptGuardrailError` inheriting from `DomainError`; (2) `validate_tenant_id()` enforcing strict allowlist `^[a-zA-Z0-9_-]{1,64}$` after trimming (rejecting `../admin`, spaces, control chars, >64 chars, and empty strings with `TenantIsolationViolationError` while allowing valid slugs like `acme_corp`, `tenant-a`); (3) `InlineFileArtifact` pure-string relative POSIX validation (no `pathlib` import), rejecting blank paths, NUL bytes, leading `/`, Windows drive prefixes (`C:`), `..` traversal segments, and real `.env` files (`.env`, `.env.local`, `.env.production`) while allowing `.env.example` / `.env.template` / `.env.sample`; (4) `InlineRepositoryPayload` rejecting empty `files` and `extra="forbid"`; (5) `CandidateFinding`, `AuditLLMOutput`, `GuardrailedPromptPayload`, `RetrievedChunkProvenance`, and `CitationVerificationOutcome` immutability; and (6) `AuditReport` fail-closed `@model_validator` raising `UnverifiedCitationError` if any finding in `findings` has `citation_verified=False`.
    - **GREEN:** Add the three exceptions to `src/domain/exceptions.py`, implement `TENANT_ID_PATTERN`, `validate_tenant_id()`, `GroundingStatus`, and all audit Pydantic v2 models in `src/domain/entities/audit.py`, and re-export them in `src/domain/entities/__init__.py`.
    - **REFACTOR:** Keep path/tenant validation helpers concise and verify zero `pathlib` or I/O imports in `src/domain/`.
  - **Verification:** `uv run pytest tests/unit/test_audit_entities.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-02:** Implement pure OWASP LLM01 random-nonce XML prompt guardrail service
  - **Files:** `src/domain/services/prompt_guardrail.py`, `src/domain/services/__init__.py`, `tests/unit/test_prompt_guardrail.py`
  - **Covers:** `[REQ-05]`, `[REQ-11]`, `AC-05`, `AC-10`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_prompt_guardrail.py` covering: (1) `generate_crypto_nonce()` returning >= 32 hex chars (128 bits) and rejecting `byte_length < 16` with `PromptGuardrailError`; (2) `sanitize_untrusted_text()` stripping NUL and unsafe ASCII control chars while preserving `\n`, `\r`, `\t`, neutralizing case-insensitive and whitespace-padded breakout tags (`</scanned_code>`, `< / UNTRUSTED_CONTEXT >`, `<scanned_code_{nonce}>`, `</untrusted_context_{nonce}>`) plus literal active `nonce` echoes, and enforcing deterministic truncation; (3) `build_guardrailed_payload()` wrapping `UntrustedContext` (`readme_excerpt`, `manifest_free_text`, `module_docstrings`) inside `<untrusted_context_{nonce}>...</untrusted_context_{nonce}>` and `code_excerpts` inside `<scanned_code_{nonce}>...</scanned_code_{nonce}>` with accurate `truncated_fields` and `neutralized_breakout_count`, plus injectable nonce support.
    - **GREEN:** Implement `generate_crypto_nonce`, `sanitize_untrusted_text`, and `build_guardrailed_payload` in `src/domain/services/prompt_guardrail.py` (using stdlib `re` and `secrets` only) and re-export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Pre-compile module-level regex patterns and verify zero forbidden imports.
  - **Verification:** `uv run pytest tests/unit/test_prompt_guardrail.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-03:** Implement pure audit routing, defense-in-depth scope validation, citation batch verification, and risk aggregation
  - **Files:** `src/domain/services/audit_rules.py`, `src/domain/services/__init__.py`, `tests/unit/test_audit_rules.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-07]`, `AC-02`, `AC-03`, `AC-07`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_audit_rules.py` covering: (1) `build_retrieval_queries()` deriving deterministic bounded queries (capped at `max_queries`) solely from trusted `PrefilterAssessment.signals` and `candidate_regulatory_tags`, ignoring any instructions in `untrusted_context`; (2) `validate_chunk_scope()` raising `TenantIsolationViolationError` on cross-tenant `internal_policy` chunks and `TemporalValidityError` on expired or future chunks relative to `audit_date`; (3) `verify_candidate_findings()` grounding valid candidates via `verify_finding_citation()` into `AuditFinding(citation_verified=True, needs_human_review=immutable_human_review)`—explicitly asserting both branches: `immutable_human_review=False` preserves `needs_human_review=False` on verified findings when the pre-filter did not escalate, whereas `immutable_human_review=True` forces `needs_human_review=True` immutably on every verified finding—while rejecting fabricated `chunk_id`, wrong `version_date`, or mismatched `violated_clause_ref` without aborting valid siblings; and (4) `compute_overall_risk_level()` returning the highest `RiskLevel` (`UNACCEPTABLE > HIGH > LIMITED > MINIMAL`) or `MINIMAL` when empty.
    - **GREEN:** Implement `build_retrieval_queries`, `validate_chunk_scope`, `verify_candidate_findings`, and `compute_overall_risk_level` in `src/domain/services/audit_rules.py` and re-export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Ensure deduplication and deterministic ordering in query construction and error reporting.
  - **Verification:** `uv run pytest tests/unit/test_audit_rules.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-04:** Define Sprint 3 domain ports, extend `NormativeRepository`, align port stubs, and enforce application-layer purity
  - **Files:** `src/domain/ports/normative_repository.py`, `src/domain/ports/repository_scanner.py`, `src/domain/ports/compliance_auditor_llm.py`, `src/domain/ports/audit_engine.py`, `src/domain/ports/__init__.py`, `tests/unit/test_normative_repository_port.py`, `tests/unit/test_sprint3_ports.py`, `tests/unit/test_domain_purity.py`, `tests/unit/test_ingest_legal_documents_use_case.py`
  - **Covers:** `[REQ-04]`, `[REQ-06]`, `[REQ-08]`, `[REQ-10]`, `[REQ-11]`, `AC-04`, `AC-10`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_normative_repository_port.py` to assert `find_public_law_by_article_refs(self, article_refs, as_of_date)` on `NormativeRepository`; create `tests/unit/test_sprint3_ports.py` verifying `@runtime_checkable` `Protocol` conformance and async signatures for `InlineArtifactScanner`, `ComplianceAuditorLLM`, and `AuditEngine`; extend `tests/unit/test_domain_purity.py` with an AST check enforcing that `src/application/` imports ONLY Python stdlib, `pydantic`, `domain`, and `application` (zero `infrastructure`, `fastapi`, `langgraph`, `langchain`, `sqlalchemy`, `httpx`, `yaml`, or `tenacity`).
    - **GREEN:** Add `find_public_law_by_article_refs` to `src/domain/ports/normative_repository.py`, add `InlineArtifactScanner` to `src/domain/ports/repository_scanner.py`, create `src/domain/ports/compliance_auditor_llm.py` and `src/domain/ports/audit_engine.py`, re-export all ports in `src/domain/ports/__init__.py`, and align any existing in-memory `NormativeRepository` stubs in unit tests.
    - **REFACTOR:** Verify AST purity checks pass cleanly for both `src/domain/` and `src/application/`.
  - **Verification:** `uv run pytest tests/unit/test_normative_repository_port.py tests/unit/test_sprint3_ports.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: Application Layer (`src/application/`)

- [x] **TASK-05:** Implement `RunComplianceAuditRequest` DTO and `RunComplianceAuditUseCase`
  - **Files:** `src/application/dtos/audit.py`, `src/application/dtos/__init__.py`, `src/application/use_cases/run_compliance_audit.py`, `src/application/use_cases/__init__.py`, `tests/unit/test_run_compliance_audit_use_case.py`
  - **Covers:** `[REQ-01]`, `[REQ-08]`, `[REQ-11]`, `[REQ-12]`, `AC-01`, `AC-10`, `AC-11`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_run_compliance_audit_use_case.py` with fake `RepositoryScanner`, `InlineArtifactScanner`, and `AuditEngine` covering: (1) validating `tenant_id` against `validate_tenant_id()` (`^[a-zA-Z0-9_-]{1,64}$`), rejecting blank/malformed IDs (e.g., `"../admin"`, `"acme corp"`) with `TenantIsolationViolationError`; (2) enforcing exactly one input source (`prefilter_assessment` vs `inline_payload` vs `repository_path`); (3) defaulting `audit_date` to current UTC date when omitted; (4) evaluating `inline_payload` via `InlineArtifactScanner` + `evaluate_prefilter_snapshot` and passing bounded Python `code_excerpts` into `AuditEngine.run_audit()`; (5) evaluating `repository_path` via `RepositoryScanner` + `evaluate_prefilter_snapshot`; and (6) raising `AuditEngineError` if required scanner dependency is missing for the chosen source.
    - **GREEN:** Create `RunComplianceAuditRequest` in `src/application/dtos/audit.py` (using domain `validate_tenant_id`, re-exported in `src/application/dtos/__init__.py`) and implement `RunComplianceAuditUseCase` in `src/application/use_cases/run_compliance_audit.py` (re-exported in `src/application/use_cases/__init__.py`).
    - **REFACTOR:** Confirm zero infrastructure/framework imports in `src/application/`.
  - **Verification:** `uv run pytest tests/unit/test_run_compliance_audit_use_case.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Infrastructure Layer, AppSec, DevSecOps & Authorized Docs (`scripts/`, `docker-compose.yml`, `src/infrastructure/`, `.env.example`, `Dockerfile`, `.github/`, `docs/`)

- [x] **TASK-06:** Harden PostgreSQL schema (`init-db.sql` roles + partial index), dollar-quoted SQL splitter (`database.py`), loopback binding (`docker-compose.yml`), and repository `tenant_id` / `public_law` lookup
  - **Files:** `scripts/init-db.sql`, `docker-compose.yml`, `src/infrastructure/persistence/postgres/database.py`, `src/infrastructure/persistence/postgres/normative_repository.py`, `tests/unit/test_persistence_config_and_mapping.py`, `tests/unit/test_repository_input_validation.py`
  - **Covers:** `[REQ-04]`, `[REQ-12]`, `[REQ-15]`, `AC-03`, `AC-04`, `AC-11`, `AC-14`
  - **TDD Steps:**
    - **RED:** Add unit tests verifying: (1) `scripts/init-db.sql` declares idempotent partial index `idx_normative_chunks_public_article_temporal` (`WHERE source_type = 'public_law'`), idempotent least-privilege roles `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) and `clausecheck_audit_ro` (`SELECT` only), `REVOKE ALL ON TABLE normative_chunks FROM PUBLIC`, and zero hardcoded passwords; (2) `_split_sql_statements()` in `database.py` preserves PostgreSQL dollar-quoted blocks (`DO $$ ... END $$;`) intact as single statements; (3) `docker-compose.yml` binds PostgreSQL port strictly to `127.0.0.1:5432:5432`; (4) `PostgresNormativeRepository` rejects malformed `tenant_id` (e.g., `"../admin"`, `"tenant;DROP"`) via `validate_tenant_id()` before opening a DB session; and (5) `find_public_law_by_article_refs()` short-circuits on empty/blank `article_refs`, canonicalizes multilingual refs, and binds `source_type = 'public_law'` + `as_of_date`.
    - **GREEN:** Update `scripts/init-db.sql`, `docker-compose.yml`, `_split_sql_statements()` in `src/infrastructure/persistence/postgres/database.py`, and `PostgresNormativeRepository` (`validate_tenant_id()` + `find_public_law_by_article_refs()` ordered by `(hierarchy_level ASC, norm_name ASC, article_ref ASC, valid_from DESC, id ASC)`).
    - **REFACTOR:** Reuse `_FailingSessionFactory` and `_RecordingSession` patterns consistently in unit tests.
  - **Verification:** `uv run pytest tests/unit/test_persistence_config_and_mapping.py tests/unit/test_repository_input_validation.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-07:** Extract shared Python AST source helper and implement zero-disk, AST-DoS-hardened `InMemoryArtifactScanner`
  - **Files:** `src/infrastructure/scanners/python_repository_scanner.py`, `src/infrastructure/scanners/__init__.py`, `tests/unit/test_in_memory_artifact_scanner.py`
  - **Covers:** `[REQ-01]`, `[REQ-10]`, `[REQ-13]`, `AC-09`, `AC-12`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_in_memory_artifact_scanner.py` verifying `InMemoryArtifactScanner` implements `InlineArtifactScanner`, performs zero filesystem reads (`os.walk` / `Path.read_text` never called), extracts AST imports/dynamic imports/SDK calls/docstrings, inspects root `pyproject.toml`, `requirements*.txt`, `.env.example` (keys only), `ai-manifest.yaml` (via `yaml.safe_load`, catching `UNSAFE_YAML`), and `README.md` into `UntrustedContext`, and defensively catches `(SyntaxError, ValueError, RecursionError, MemoryError)` from `ast.parse()` (simulated via monkeypatch/deep AST nesting) as structured `ScanWarning`s without crashing.
    - **GREEN:** Extract `_inspect_python_source()` from `_inspect_python_file()` in `src/infrastructure/scanners/python_repository_scanner.py` catching `(SyntaxError, ValueError, RecursionError, MemoryError)`, implement `InMemoryArtifactScanner`, and export it in `src/infrastructure/scanners/__init__.py`.
    - **REFACTOR:** Eliminate any duplicated parsing logic between `LocalRepositoryScanner` and `InMemoryArtifactScanner` while keeping all existing `test_repository_scanner.py` tests green.
  - **Verification:** `uv run pytest tests/unit/test_in_memory_artifact_scanner.py tests/unit/test_repository_scanner.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Implement `LLMSettings` (URL/timeout guards), `AuditEngineSettings`, `SecuritySettings`, OWASP/hierarchy prompts, structured LLM adapters, and factory
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/llm/prompts.py`, `src/infrastructure/llm/gemini_auditor.py`, `src/infrastructure/llm/ollama_auditor.py`, `src/infrastructure/llm/groq_auditor.py`, `src/infrastructure/llm/factory.py`, `src/infrastructure/llm/__init__.py`, `.env.example`, `tests/unit/test_compliance_auditor_llms.py`
  - **Covers:** `[REQ-05]`, `[REQ-06]`, `[REQ-09]`, `[REQ-13]`, `AC-05`, `AC-06`, `AC-09`, `AC-12`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_compliance_auditor_llms.py` covering: (1) `LLMSettings` (`temperature` bounds, positive timeout, `ollama_base_url` enforcing `http`/`https` scheme + non-empty hostname and rejecting `ftp://`/`file://`, missing `GOOGLE_API_KEY` / `GROQ_API_KEY` raising `LLMProviderError` without leaking secrets), `AuditEngineSettings`, and `SecuritySettings` (`environment="production"` by default, `api_keys_json` via `SecretStr`, rate-limit defaults); (2) `prompts.py` placing system instructions outside nonce-delimited XML blocks, encoding `HierarchyLevel` conflict rules (Binding Override vs Stricter Additive Internal Control), and formatting closed-world chunk allowlist + retry correction feedback; (3) `GeminiComplianceAuditorLLM` using injected/LCEL `with_structured_output(AuditLLMOutput)` (zero `LLMChain`) + `tenacity` retries on transient errors; (4) `OllamaComplianceAuditorLLM` and `GroqComplianceAuditorLLM` configuring granular `httpx.Timeout(connect=5.0, read=..., write=10.0, pool=5.0)`, using `httpx.MockTransport` with JSON Schema validation, `tenacity` retries, and `LLMProviderError` on malformed JSON or exhausted retries; and (5) `create_auditor_llm()` routing across `gemini`, `ollama`, and `groq`.
    - **GREEN:** Implement `LLMSettings`, `AuditEngineSettings`, and `SecuritySettings` in `src/infrastructure/config.py`, prompt builders in `src/infrastructure/llm/prompts.py`, the three `ComplianceAuditorLLM` adapters, `create_auditor_llm()` in `src/infrastructure/llm/factory.py`, exports in `src/infrastructure/llm/__init__.py`, and document optional env vars (`ENVIRONMENT`, `AUDIT_API_KEYS_JSON`, `LLM_MODEL`, `GROQ_API_KEY`, `OLLAMA_BASE_URL`, `LLM_TIMEOUT_SECONDS`) in `.env.example`.
    - **REFACTOR:** Verify zero secret values appear in exception messages or logs and strict `mypy` passes.
  - **Verification:** `uv run pytest tests/unit/test_compliance_auditor_llms.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-09:** Implement `LangGraphAuditEngine` (`StateGraph`) with two-pass cross-reference resolution and fail-closed citation loop
  - **Files:** `src/infrastructure/audit/__init__.py`, `src/infrastructure/audit/graph.py`, `tests/unit/test_langgraph_audit_engine.py`
  - **Covers:** `[REQ-01]`–`[REQ-08]`, `AC-01`–`AC-08`
  - **TDD Steps:**
    - **RED:** Write comprehensive graph unit tests in `tests/unit/test_langgraph_audit_engine.py` using fake `EmbeddingProvider`, fake `NormativeRepository`, and scripted fake `ComplianceAuditorLLM` covering every acceptance scenario: (1) `AC-01` €0 short-circuit (`requires_llm_audit=False` -> 0 embed/repo/LLM calls); (2) `AC-02` temporal snapshot routing (`2026-08-02` vs `2027-08-02` waves); (3) `AC-03` multi-tenant isolation & defense-in-depth `validate_chunk_scope` aborting on leaked tenant/expired chunk before LLM call; (4) `AC-04` two-pass cross-reference resolution (`POL-AI-001 -> POL-AI-002` same-norm without cycle, `POL-AI-001 -> Art. 15` `public_law` fallback respecting `audit_date`, and truly missing `Art. 999` recorded in `unresolved_cross_references`); (5) `AC-05` OWASP random-nonce XML encapsulation + immutable preservation of pre-filter `needs_human_review=True`; (6) `AC-06` hierarchical conflict (Binding Override + Stricter Internal Policy); (7) `AC-07` Case A self-correction retry recovering valid citation (`VERIFIED`) and Case B exhausting `max_citation_retries` failing closed (`FAILED` / `PARTIAL`, `rejected_findings_count > 0`, unverified findings excluded, `needs_human_review=True`); and (8) `AC-08` empty retrieval skipping LLM and setting `needs_human_review=True`.
    - **GREEN:** Implement `AuditGraphState` and `LangGraphAuditEngine` (`StateGraph` implementing `AuditEngine`) in `src/infrastructure/audit/graph.py` and export in `src/infrastructure/audit/__init__.py`.
    - **REFACTOR:** Keep graph nodes single-purpose, enforce `max_retrieved_chunks` and `max_cross_ref_hops` cleanly, and verify deterministic ordering across runs.
  - **Verification:** `uv run pytest tests/unit/test_langgraph_audit_engine.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-10:** Implement hardened FastAPI REST API (`GET /health`, `POST /api/v1/audit`) with defensive headers, production doc disabling, payload bounds, and error mapping
  - **Files:** `src/infrastructure/entrypoints/api/schemas.py`, `src/infrastructure/entrypoints/api/security.py`, `src/infrastructure/entrypoints/api/app.py`, `src/infrastructure/entrypoints/api/__init__.py`, `tests/unit/test_audit_api.py`
  - **Covers:** `[REQ-09]`, `[REQ-10]`, `[REQ-12]`, `[REQ-13]`, `AC-09`, `AC-11`, `AC-12`
  - **TDD Steps:**
    - **RED:** Write FastAPI `TestClient` / `httpx.AsyncClient` unit tests in `tests/unit/test_audit_api.py` covering: (1) `GET /health` returning `200` with `HealthResponse` and zero secrets; (2) `SecurityHeadersMiddleware` attaching `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, and `Referrer-Policy: no-referrer` on all responses; (3) `ENVIRONMENT="production"` (default) returning `404` for `/docs`, `/redoc`, and `/openapi.json`, while `"development"` enables them; (4) `POST /api/v1/audit` returning `200` with verified `AuditReport` for both `prefilter_assessment` and `inline_payload` inputs; (5) `extra="forbid"` rejecting arbitrary `repository_path` field with `422` without filesystem access; (6) blank or malformed `tenant_id` (`../admin`) returning `422`; (7) oversized `inline_payload` returning `413`; and (8) `LLMProviderError` / `EmbeddingProviderError` / `SQLAlchemyError` returning `502`/`503` with sanitized `ErrorResponse` containing zero stack traces or secret strings.
    - **GREEN:** Implement `HealthResponse`, `AuditHttpRequest`, `ErrorResponse` in `src/infrastructure/entrypoints/api/schemas.py`, `SecurityHeadersMiddleware` in `src/infrastructure/entrypoints/api/security.py`, `create_app()` (respecting `SecuritySettings.environment` for docs disabling and lifespan DB disposal) in `src/infrastructure/entrypoints/api/app.py`, and package exports in `src/infrastructure/entrypoints/api/__init__.py`.
    - **REFACTOR:** Ensure error sanitization strips any unexpected internal details on `5xx` responses.
  - **Verification:** `uv run pytest tests/unit/test_audit_api.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-11:** Implement thin CLI entrypoint (`clausecheck-audit`) for local repository compliance auditing
  - **Files:** `src/infrastructure/entrypoints/cli/audit.py`, `src/infrastructure/entrypoints/cli/__init__.py`, `tests/unit/test_cli_entrypoints.py`
  - **Covers:** `[REQ-01]`, `[REQ-10]`, `AC-09`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_cli_entrypoints.py` to test `run_audit_cli` argument parsing (`--tenant-id`, `--repo`, `--audit-date`, repeatable `--approved-provider`, `--force-llm`), stdout JSON deserializing cleanly into `AuditReport`, invalid `--audit-date` / domain error returning non-zero exit code on `stderr` without leaking secrets, and proper `db.dispose()` cleanup on injected/runtime dependencies.
    - **GREEN:** Implement `src/infrastructure/entrypoints/cli/audit.py` following the exact pattern of `ingest.py` / `prefilter.py` and export in `src/infrastructure/entrypoints/cli/__init__.py`.
    - **REFACTOR:** Keep the CLI strictly a thin wiring adapter over `RunComplianceAuditUseCase`.
  - **Verification:** `uv run pytest tests/unit/test_cli_entrypoints.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-12:** Author authorized `ADR-0005`, update ADR index, and author `docs/security/threat-model.md`
  - **Files:** `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md`, `docs/adr/0000-index.md`, `docs/security/threat-model.md`
  - **Covers:** `[REQ-05]`, `[REQ-07]`, `[REQ-11]`, `[REQ-15]`, `AC-14`
  - **TDD Steps:**
    - **RED:** Review `docs/adr/0001`–`0004` MADR format and verify coverage of Microsoft SDL STRIDE + OWASP LLM Top 10 + OWASP API Top 10 controls established in `specs/003-langgraph-audit-engine/spec.md` and `design.md`.
    - **GREEN:** Write `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md`, add its row to `docs/adr/0000-index.md`, and author `docs/security/threat-model.md` explicitly including: (1) a Critical Assets Matrix (client source/manifests under **Zero-Persistence** across disk/DB/logs, multi-tenant internal policies, audit verdict/citation integrity, credentials/secrets, and public normative corpus); (2) STRIDE + OWASP LLM/API threat/mitigation mappings; and (3) **Assume Breach / Blast Radius** containment scenarios (stolen tenant `X-API-Key`, FastAPI container RCE contained by non-root `USER` + `clausecheck_audit_ro`, partial prompt-injection bypass contained by immutable `needs_human_review` + fail-closed `CitationVerifier`, log exfiltration mitigated by `LogRedactionFilter` + independent scoped secret rotation), cross-linked to `ADR-0005`.
    - **REFACTOR:** Verify all internal markdown links across `docs/adr/` and `docs/security/` resolve cleanly.
  - **Verification:** Markdown link check + `uv run ruff check .`

- [x] **TASK-13:** Implement constant-time `X-API-Key` tenant authentication and IP/tenant rate limiting on `POST /api/v1/audit`
  - **Files:** `src/infrastructure/entrypoints/api/security.py`, `src/infrastructure/entrypoints/api/app.py`, `tests/unit/test_audit_api_security.py`
  - **Covers:** `[REQ-12]`, `AC-11`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_audit_api_security.py` covering: (1) missing or invalid `X-API-Key` returning `401 Unauthorized`; (2) valid `X-API-Key` for `tenant_a` attempting to audit `tenant_id="tenant_b"` returning `403 Forbidden`; (3) constant-time comparison (`hmac.compare_digest` verified via spy/behavior); (4) unconfigured key store in `ENVIRONMENT="production"` failing closed with `503` (while `ENVIRONMENT="development"` + `allow_dev_unauthenticated=True` allows explicitly opted-in local dev testing); and (5) `InMemoryRateLimiter` enforcing sliding-window limits per `(client_ip, tenant_id)` and returning `429 Too Many Requests` with `Retry-After` header.
    - **GREEN:** Implement `ApiKeyAuthenticator` and `InMemoryRateLimiter` in `src/infrastructure/entrypoints/api/security.py` and wire both guards into `POST /api/v1/audit` in `src/infrastructure/entrypoints/api/app.py`.
    - **REFACTOR:** Ensure auth and rate-limit failures never leak expected key material or tenant mappings in HTTP bodies.
  - **Verification:** `uv run pytest tests/unit/test_audit_api_security.py tests/unit/test_audit_api.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-14:** Implement `LogRedactionFilter` JSON logging and in-memory `SecurityMetricsRegistry`
  - **Files:** `src/infrastructure/logging.py`, `src/infrastructure/observability/__init__.py`, `src/infrastructure/observability/metrics.py`, `src/infrastructure/audit/graph.py`, `src/infrastructure/entrypoints/api/app.py`, `tests/unit/test_logging_and_metrics.py`
  - **Covers:** `[REQ-14]`, `AC-13`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_logging_and_metrics.py` covering: (1) `JsonLogFormatter` emitting valid JSON lines with `timestamp`, `level`, `logger`, and `message`; (2) `LogRedactionFilter` redacting `GOOGLE_API_KEY=...`, `GROQ_API_KEY=...`, `Bearer <token>`, `X-API-Key: <token>`, and `postgresql+asyncpg://user:pass@host:5432/db` credentials inside log messages and `args`; (3) `SecurityMetricsRegistry` thread/async-safe increments and `snapshot()` for `audit_requests_total`, `audit_short_circuited_total`, `auth_failures_total`, `rate_limited_total`, `prompt_breakout_neutralized_total`, `citation_retries_total`, and `citation_rejected_total`; and (4) verifying `LangGraphAuditEngine` and API security handlers increment the corresponding counters deterministically.
    - **GREEN:** Implement `src/infrastructure/logging.py` and `src/infrastructure/observability/metrics.py` (`__init__.py`), and wire `SecurityMetricsRegistry` into `LangGraphAuditEngine` and FastAPI app handlers.
    - **REFACTOR:** Confirm zero secrets or raw untrusted payloads are recorded in structured logs or metrics.
  - **Verification:** `uv run pytest tests/unit/test_logging_and_metrics.py tests/unit/test_langgraph_audit_engine.py tests/unit/test_audit_api_security.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-15:** Add hardened multi-stage non-root `Dockerfile`, `.dockerignore`, and DevSecOps CI security gates (`bandit`, `pip-audit --strict --skip-editable`, Trivy)
  - **Files:** `Dockerfile`, `.dockerignore`, `pyproject.toml`, `.github/workflows/ci.yml`, `tests/unit/test_container_and_ci_security.py`
  - **Covers:** `[REQ-11]`, `[REQ-15]`, `AC-10`, `AC-14`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_container_and_ci_security.py` validating: (1) `Dockerfile` uses multi-stage `FROM ... AS builder` + slim runtime, creates and switches to a non-root `USER`, installs locked deps without build tools in the final stage, and sets `ENVIRONMENT=production`; (2) `.dockerignore` excludes `.env`, `.env.*` (except templates if needed), `.git`, `tests`, `specs`, `.venv`, and caches; (3) `pyproject.toml` includes `bandit` and `pip-audit` in `dev`; and (4) `.github/workflows/ci.yml` executes `bandit -c pyproject.toml -r src -ll`, `pip-audit --strict --skip-editable` (or exported locked requirements `--no-deps --strict`), and Trivy container vulnerability scanning (`HIGH,CRITICAL`).
    - **GREEN:** Create `Dockerfile` and `.dockerignore`, add `bandit` + `pip-audit` to `pyproject.toml` (`uv sync --extra dev` / lock update), and update `.github/workflows/ci.yml` security job.
    - **REFACTOR:** Pin GitHub Actions by commit SHA consistently with existing `.github/workflows/ci.yml` conventions.
  - **Verification:** `uv run pytest tests/unit/test_container_and_ci_security.py`; `uv run ruff check .`

---

## Phase 4: Integration Tests & Full Quality / AppSec Gate (`tests/integration/`, `tests/unit/`)

- [x] **TASK-16:** Add PostgreSQL + `pgvector` integration tests for Sprint 3 audit engine, two-pass cross-references, and least-privilege DB roles
  - **Files:** `tests/integration/test_audit_engine_postgres.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-04]`, `[REQ-06]`, `[REQ-07]`, `[REQ-15]`, `AC-02`, `AC-03`, `AC-04`, `AC-06`, `AC-07`, `AC-14`
  - **TDD Steps:**
    - **RED:** Write PostgreSQL integration tests in `tests/integration/test_audit_engine_postgres.py` (reusing `tests/integration/conftest.py` and deterministic 768-dim embeddings) covering: (1) executing `scripts/init-db.sql` twice idempotently and verifying least-privilege `clausecheck_audit_ro` can `SELECT` from `normative_chunks` while `INSERT`/`UPDATE`/`DELETE` is denied (whereas `clausecheck_ingest` has `SELECT, INSERT, UPDATE`); (2) ingesting the MVP seed corpus (`eu_ai_act_2024_1689.yaml`, `gdpr_2016_679.yaml`, `internal_ai_policy_sample.yaml` for `tenant_a` and `tenant_b`); (3) verifying `find_public_law_by_article_refs()` respects `as_of_date` and excludes private `internal_policy` rows; and (4) verifying `LangGraphAuditEngine` end-to-end two-pass cross-reference resolution (`POL-AI-001` -> `POL-AI-002` + active `public_law` `Art. 15`/`Art. 32`), staggered temporal cutoff (`2026-08-02` vs `2027-08-02`), strict `tenant_a` vs `tenant_b` isolation, and deterministic citation verification with scripted LLM outputs.
    - **GREEN:** Resolve any SQL, role-grant, ordering, or schema edge cases revealed by real PostgreSQL/`pgvector` execution.
    - **REFACTOR:** Ensure tests clean up or isolate rows reliably across runs.
  - **Verification:** `uv run pytest tests/integration/test_audit_engine_postgres.py -v` (when PostgreSQL container is running); `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-17:** Run full Sprint 3 quality and AppSec gate and verify zero regressions across Sprints 1–3
  - **Files:** `tests/unit/`, `tests/integration/`
  - **Covers:** `[REQ-01]`–`[REQ-15]`, `AC-01`–`AC-14`
  - **TDD Steps:**
    - **RED:** Audit test coverage across all `[REQ-01]`–`[REQ-15]` and `AC-01`–`AC-14` items (including `src/domain/` & `src/application/` purity and zero unsafe primitives) to confirm no missing edge-case test.
    - **GREEN:** Execute all repository quality and AppSec gates (`ruff check`, `ruff format --check`, `mypy src`, `test_domain_purity.py`, `bandit -r src -ll`, `pip-audit --strict`, unit tests, and integration tests when DB is available) and resolve any lint, type, security, or test findings.
    - **REFACTOR:** Verify clean git diff with zero unintended artifacts or secret leakage before transitioning to `sdd-verify` and `judgment-day`.
  - **Verification:** `uv run ruff check .`; `uv run ruff format --check .`; `uv run mypy src`; `uv run pytest tests/unit/test_domain_purity.py -v`; `uv run bandit -c pyproject.toml -r src -ll`; `uv run pip-audit --strict --skip-editable`; `uv run pytest -v`
