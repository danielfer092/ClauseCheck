# Implementation Tasks: MCP Server, Transparency Generators, SARIF v2.1.0 & Reusable CI/CD Gate (`005-mcp-server-and-sarif`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order from inner layers outward (`domain` -> `application` -> `infrastructure` -> `CI/CD & docs` -> `integration & E2E`). Never skip verification commands between tasks. Enforce `ADR-0001`, `ADR-0002`, `ADR-0004`, `ADR-0005`, `ADR-0006`, and `ADR-0007` throughout. All test fixtures MUST use synthetic low-entropy secrets (`"AIza" + "0" * 16`, `"sk-test-" + "0" * 16`) so `gitleaks` produces zero false positives.

---

## Phase 1: Domain Layer (`src/domain/`)

- [x] **TASK-01:** Add `ArtifactExportError` and `MCPBoundaryError`, pure artifact/query DTOs (`ComplianceArtifactBundle`, `NormativeQueryResultItem`), pure `TextScrubberPort`, and forbid `"mcp"` in `test_domain_purity.py`
  - **Files:** `src/domain/exceptions.py`, `src/domain/entities/artifacts.py`, `src/domain/entities/__init__.py`, `src/domain/ports/compliance_artifacts.py`, `src/domain/ports/__init__.py`, `tests/unit/test_domain_purity.py`, `tests/unit/test_sprint5_domain_artifacts.py`
  - **Covers:** `[REQ-01]`, `AC-01`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_domain_purity.py` to include `"mcp"` in `FORBIDDEN_DOMAIN_IMPORTS` and assert the AST detector catches `import mcp` and `from mcp.server.mcpserver import MCPServer`. Create `tests/unit/test_sprint5_domain_artifacts.py` asserting: (1) `ArtifactExportError` and `MCPBoundaryError` inherit from `DomainError`; (2) `ComplianceArtifactBundle` and `NormativeQueryResultItem` enforce `frozen=True`, `extra="forbid"`, non-negative counts, and bounded non-empty `excerpt`; (3) `TextScrubberPort` is a `@runtime_checkable` `Protocol` with `scrub(self, text: str) -> str`.
    - **GREEN:** Add `ArtifactExportError` and `MCPBoundaryError` to `src/domain/exceptions.py`; implement `src/domain/entities/artifacts.py` and `src/domain/ports/compliance_artifacts.py` using only Python stdlib and `pydantic`; export new symbols in `__init__.py`.
    - **REFACTOR:** Confirm zero I/O or SDK imports in `src/domain/` and verify `mypy --strict` passes cleanly.
  - **Verification:** `uv run pytest tests/unit/test_domain_purity.py tests/unit/test_sprint5_domain_artifacts.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-02:** Implement pure artifact sanitizer and risk gate evaluator (`normalize_sarif_relative_uri`, `neutralize_github_workflow_commands`, `escape_markdown_and_html`, `evaluate_risk_gate`)
  - **Files:** `src/domain/services/artifact_sanitizer.py`, `src/domain/services/__init__.py`, `tests/unit/test_sprint5_domain_artifacts.py`
  - **Covers:** `[REQ-01]`, `[REQ-06]`, `[REQ-07]`, `[REQ-08]`, `AC-07`, `AC-08`, `AC-09`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_sprint5_domain_artifacts.py` asserting: (1) `normalize_sarif_relative_uri` normalizes `./src\\app.py` -> `("src/app.py", False)` and neutralizes `../etc/passwd`, `/etc/passwd`, `C:\\Windows\\win.ini`, `file:///tmp/a.py`, empty strings, and NUL/control characters to `("_redacted_unsafe_path_", True)`; (2) `neutralize_github_workflow_commands` defangs `::error::`, `::warning::`, `::set-output`, `::add-mask`, `::save-state` (case-insensitive); (3) `escape_markdown_and_html` strips control chars, escapes `<script>`/`<`/`>`, and escapes `|`/backticks/brackets in `inline_table=True` mode; (4) `evaluate_risk_gate` returns `False` for `NONE`, returns `True` when `overall_risk_level >= threshold`, and returns `True` fail-closed when `grounding_status == FAILED` for any non-`NONE` threshold.
    - **GREEN:** Implement `src/domain/services/artifact_sanitizer.py` in pure Python stdlib and export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Pre-compile regexes and verify `test_domain_purity.py` stays green.
  - **Verification:** `uv run pytest tests/unit/test_sprint5_domain_artifacts.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-03:** Implement pure OASIS SARIF v2.1.0 exporter (`export_audit_report_to_sarif`, `build_sarif_rule_id`, `compute_sarif_fingerprint`) with fail-closed citation grounding
  - **Files:** `src/domain/services/sarif_exporter.py`, `src/domain/services/__init__.py`, `tests/unit/test_sarif_exporter.py`
  - **Covers:** `[REQ-01]`, `[REQ-06]`, `AC-07`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_sarif_exporter.py` testing: (1) top-level OASIS SARIF v2.1.0 envelope (`$schema`, `version == "2.1.0"`, `runs[0].tool.driver`); (2) deterministic `RiskLevel` mapping (`UNACCEPTABLE`/`HIGH` -> `"error"`, `LIMITED` -> `"warning"`, `MINIMAL` -> `"note"`); (3) deduplicated deterministically ordered `rules[]` and stable SHA-256 `partialFingerprints["primaryLocationLineHash"]`; (4) relative POSIX path normalization, `region.startLine` emission when `line_number >= 1`, and neutralization of `../` or `/etc/passwd` with `path_neutralized: true`; (5) `runs[0].properties` and per-result traceability metadata (`chunk_id`, `version_date`, `citation_verified`, `needs_human_review`, `required_artifact`); (6) `TextScrubberPort` redacting synthetic credentials from `message.text`; and (7) fail-closed `UnverifiedCitationError` if an unverified finding (`citation_verified=False` via model-copy/bypass) is passed.
    - **GREEN:** Implement `src/domain/services/sarif_exporter.py` and re-export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Verify JSON serializability (`json.dumps`) and pure domain compliance (`test_domain_purity.py`).
  - **Verification:** `uv run pytest tests/unit/test_sarif_exporter.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-04:** Implement pure deterministic transparency and PR summary generators (`generate_model_card_markdown`, `generate_art50_transparency_notice_markdown`, `generate_pr_summary_markdown` with `<!-- clausecheck-compliance-summary -->`)
  - **Files:** `src/domain/services/transparency_generator.py`, `src/domain/services/__init__.py`, `tests/unit/test_transparency_generators.py`
  - **Covers:** `[REQ-01]`, `[REQ-07]`, `AC-08`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_transparency_generators.py` asserting: (1) Model Card includes System Overview, detected AI signals/Shadow AI, Risk Posture, verified findings (`chunk_id` + `version_date`), Normative Provenance Ledger, and mandatory human-review warning banner when `needs_human_review=True` or `grounding_status != VERIFIED`; (2) EU AI Act Art. 50 Transparency Notice includes disclosure statement, detected capabilities/providers, grounded citations only, escalation status, and legal disclaimer; (3) PR Summary starts with exact line 1 `<!-- clausecheck-compliance-summary -->` and includes concise grounded summary table; (4) all three generators escape `<script>alert(1)</script>`, Markdown table/link breakouts, and `::error::fake` workflow commands, apply injected `TextScrubberPort` against synthetic secrets, and raise `UnverifiedCitationError` on unverified findings.
    - **GREEN:** Implement `src/domain/services/transparency_generator.py` (`PR_COMMENT_MARKER = "<!-- clausecheck-compliance-summary -->"`) and export in `src/domain/services/__init__.py`.
    - **REFACTOR:** Ensure deterministic output across repeated calls with identical inputs and zero domain purity violations.
  - **Verification:** `uv run pytest tests/unit/test_transparency_generators.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: Application Layer (`src/application/`)

- [x] **TASK-05:** Implement stateless `GenerateComplianceArtifactsUseCase`, multi-tenant temporal `QueryNormativeCorpusUseCase`, and application DTOs (`src/application/dtos/artifacts.py`)
  - **Files:** `src/application/dtos/artifacts.py`, `src/application/dtos/__init__.py`, `src/application/use_cases/generate_compliance_artifacts.py`, `src/application/use_cases/query_normative_corpus.py`, `src/application/use_cases/__init__.py`, `tests/unit/test_artifact_and_query_use_cases.py`
  - **Covers:** `[REQ-01]`, `[REQ-04]`, `[REQ-06]`, `[REQ-07]`, `AC-01`, `AC-05`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_artifact_and_query_use_cases.py` asserting: (1) `GenerateComplianceArtifactsRequest` rejects all-`False` flags (`ArtifactExportError`) and `GenerateComplianceArtifactsUseCase.execute()` returns a stateless `ComplianceArtifactBundle` containing only requested artifacts with injected `TextScrubberPort` applied and zero I/O; (2) `QueryNormativeCorpusRequest` validates `tenant_id` (`validate_tenant_id`), non-blank bounded `query`, and `limit` in `1..20`; (3) `QueryNormativeCorpusUseCase.execute()` defaults `as_of_date` to UTC today, calls `EmbeddingProvider.embed_texts` + `NormativeRepository.hybrid_search`, filters out any out-of-scope tenant or inactive temporal chunks via defense-in-depth `validate_chunk_scope`, and scrubs/bounds `excerpt`.
    - **GREEN:** Implement `src/application/dtos/artifacts.py`, `src/application/use_cases/generate_compliance_artifacts.py`, and `src/application/use_cases/query_normative_corpus.py`, exporting them from package `__init__.py`.
    - **REFACTOR:** Confirm `test_domain_purity.py` passes for both `src/domain/` and `src/application/`.
  - **Verification:** `uv run pytest tests/unit/test_artifact_and_query_use_cases.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Infrastructure Layer (`src/infrastructure/` & `docs/mcp/`)

- [x] **TASK-06:** Add `MCPSettings` in `config.py`, `DefaultTextScrubber` in `scrubber.py`, and MCP transport/workspace security guards (`src/infrastructure/entrypoints/mcp/security.py`)
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/observability/scrubber.py`, `src/infrastructure/entrypoints/mcp/security.py`, `tests/unit/test_mcp_security.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-10]`, `AC-02`, `AC-03`, `AC-04`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_mcp_security.py` testing: (1) `MCPSettings` defaults (`mcp_transport="stdio"`, `mcp_host="127.0.0.1"`, `mcp_allow_local_artifact_writes=False`) and validation rejecting NUL/control chars in `mcp_allowed_root`, invalid `mcp_default_tenant_id`, and `..` in `mcp_streamable_http_path`; (2) `DefaultTextScrubber` satisfies `isinstance(..., TextScrubberPort)` and redacts synthetic secrets; (3) `resolve_confined_workspace_path` accepts valid subdirectories inside `allowed_root` and raises `MCPBoundaryError` on `../outside`, absolute external path, NUL/control chars, non-directory, and symlink escaping `allowed_root`; (4) `resolve_confined_output_file` confines output files to `allowed_root`; (5) `enforce_stdio_stderr_isolation` overrides `SECURITY_AUDIT_STREAM=stdout` to `"stderr"` and rebinds stdout `logging.StreamHandler`s to `sys.stderr`; (6) `build_resource_security()`, `build_remote_transport_security()`, and `validate_remote_auth_posture()` failing closed in `ENVIRONMENT="production"` when `token_verifier is None`.
    - **GREEN:** Add `MCPSettings` to `src/infrastructure/config.py`, `DefaultTextScrubber` to `src/infrastructure/observability/scrubber.py`, and implement `src/infrastructure/entrypoints/mcp/security.py`.
    - **REFACTOR:** Ensure error messages from `MCPBoundaryError` never leak host absolute paths or secrets.
  - **Verification:** `uv run pytest tests/unit/test_mcp_security.py tests/unit/test_observability_config.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-07:** Implement `MCPServer` (`mcp==2.3.0`) entrypoint, schemas, 4 aggregated snapshot tools, dual-transport factory (`stdio` + `streamable_http_app`), and `TelemetryPort` (`surface="mcp"`) instrumentation
  - **Files:** `src/infrastructure/entrypoints/mcp/schemas.py`, `src/infrastructure/entrypoints/mcp/server.py`, `src/infrastructure/entrypoints/mcp/__init__.py`, `tests/unit/test_mcp_server.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-04]`, `[REQ-10]`, `AC-02`, `AC-03`, `AC-04`, `AC-05`, `AC-11`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_mcp_server.py` (with fake `AuditEngine`, `NormativeRepository`, `EmbeddingProvider`, and recording `TelemetryPort`) asserting: (1) `create_mcp_server` builds a real `mcp.server.mcpserver.MCPServer` registering `audit_repository_snapshot`, `prefilter_repository_snapshot`, `query_regulations`, and `generate_compliance_artifacts`; (2) `audit_repository_snapshot` passes `surface="mcp"`, preserves `€0` short-circuiting, and bundles requested stateless SARIF/Model Card/Art. 50 artifacts in one call; (3) `prefilter_repository_snapshot` makes zero DB/LLM calls; (4) `query_regulations` enforces `validate_tenant_id`, multi-tenant isolation, and `as_of_date`; (5) `generate_compliance_artifacts` returns structured artifacts statelessly by default, blocks `output_dir` in `streamable_http` (`security.mcp.remote_path_forbidden`), and only allows local disk write in `stdio` when `mcp_allow_local_artifact_writes=True` and path is confined under `MCP_ALLOWED_ROOT`; (6) `streamable_http` mode rejects `repository_path` on all tools (`security.mcp.remote_path_forbidden`) while accepting `inline_payload`/`prefilter_assessment`, and `create_streamable_http_app()` fails closed in `production` without `token_verifier`; (7) telemetry uses bounded labels (`surface="mcp"`, `mcp.tool_name`, `mcp.transport`, `outcome`) with zero `repository_path`, raw `tenant_id`, or query text, HMAC-hashed `SecurityAuditEvent` on `stderr`, and scrubbed error messages.
    - **GREEN:** Implement `src/infrastructure/entrypoints/mcp/schemas.py`, `src/infrastructure/entrypoints/mcp/server.py`, and exports in `src/infrastructure/entrypoints/mcp/__init__.py`.
    - **REFACTOR:** Confirm `run_stdio_server()` has zero `stdout` writes outside JSON-RPC and properly flushes/shuts down `TelemetryPort` and `DatabaseManager` in `finally`/lifespan.
  - **Verification:** `uv run pytest tests/unit/test_mcp_server.py tests/unit/test_mcp_security.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Extend `cli/audit.py` with artifact export flags (`--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`) and fail-closed `--fail-on-risk` exit code `2` (persisting artifacts BEFORE returning exit code `2`)
  - **Files:** `src/infrastructure/entrypoints/cli/audit.py`, `tests/unit/test_cli_entrypoints.py`
  - **Covers:** `[REQ-08]`, `AC-09`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_cli_entrypoints.py` asserting: (1) all existing CLI invocations remain backward-compatible (`--fail-on-risk` defaults to `NONE`, exit `0`); (2) `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, and `--pr-comment-out` write scrubbed SARIF v2.1.0 and Markdown artifacts (`PR_COMMENT_MARKER` on PR summary) while keeping `stdout` strictly valid `AuditReport` JSON; (3) when `--fail-on-risk HIGH` triggers on `HIGH`/`UNACCEPTABLE` risk OR `grounding_status="FAILED"`, all requested artifact files are ALREADY persisted on disk BEFORE returning exit code `2`; (4) output paths containing NUL or ASCII control characters fail cleanly with exit code `1`.
    - **GREEN:** Update `_build_parser()` and `run_audit_cli()` in `src/infrastructure/entrypoints/cli/audit.py` to integrate `GenerateComplianceArtifactsUseCase(text_scrubber=DefaultTextScrubber())` and `evaluate_risk_gate`.
    - **REFACTOR:** Keep error output on `stderr` scrubbed via `scrub_text` and verify existing CLI tests stay green.
  - **Verification:** `uv run pytest tests/unit/test_cli_entrypoints.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-09:** Create zero-friction IDE/agentic client templates (`docs/mcp/` for Claude Code, OpenCode, Cursor/Antigravity) and document `MCP_*` environment variables in `.env.example`
  - **Files:** `docs/mcp/README.md`, `docs/mcp/claude-code.mcp.json`, `docs/mcp/opencode.json`, `docs/mcp/cursor-antigravity.mcp.json`, `.env.example`, `tests/unit/test_container_and_ci_security.py`
  - **Covers:** `[REQ-05]`, `AC-06`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_container_and_ci_security.py` asserting: (1) `docs/mcp/claude-code.mcp.json`, `docs/mcp/opencode.json`, and `docs/mcp/cursor-antigravity.mcp.json` parse as valid JSON, invoke `uv run` with `infrastructure.entrypoints.mcp.server` in `stdio` mode, set `MCP_ALLOWED_ROOT` placeholder, and contain zero hardcoded secrets or user-specific absolute paths (`C:\Users`, `/Users/`, `/home/`); (2) `.env.example` documents `MCP_TRANSPORT`, `MCP_ALLOWED_ROOT`, and `MCP_ALLOW_LOCAL_ARTIFACT_WRITES` with safe defaults.
    - **GREEN:** Author `docs/mcp/README.md`, the three JSON templates, and append safe `MCP_*` defaults to `.env.example`.
    - **REFACTOR:** Verify templates match exact `MCPSettings` environment variable names.
  - **Verification:** `uv run pytest tests/unit/test_container_and_ci_security.py -v`; `uv run ruff check .`

---

## Phase 4: Reusable CI/CD, ADR Acceptance & Documentation

- [x] **TASK-10:** Add hardened composite GitHub Action (`.github/actions/clausecheck-audit/action.yml`), reusable workflow (`.github/workflows/compliance-gate.yml`), promote `ADR-0007` to `Accepted`, and synchronize `README.md`
  - **Files:** `.github/actions/clausecheck-audit/action.yml`, `.github/workflows/compliance-gate.yml`, `docs/adr/0007-mcp-dual-transport-and-compliance-artifact-export.md`, `docs/adr/0000-index.md`, `README.md`, `tests/unit/test_container_and_ci_security.py`
  - **Covers:** `[REQ-09]`, `[REQ-11]`, `AC-10`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_container_and_ci_security.py` asserting: (1) `.github/workflows/compliance-gate.yml` triggers via `on: workflow_call` (zero `pull_request_target`), defines minimal `permissions` (`contents: read`, `security-events: write`, `pull-requests: write`), pins every external `uses:` action to a 40-char lowercase hex SHA, sets `persist-credentials: false` on `actions/checkout`, contains zero direct `${{ inputs.* }}` or `${{ github.event.* }}` inside `run:` shell commands, runs `github/codeql-action/upload-sarif` with `if: always()`, and upserts PR comments idempotently using `<!-- clausecheck-compliance-summary -->`; (2) `.github/actions/clausecheck-audit/action.yml` parses cleanly via `yaml.safe_load`, binds all inputs via `env:`, writes SARIF/transparency/PR artifacts, captures exit code `2` cleanly, and contains zero shell interpolation of `${{ inputs.* }}`.
    - **GREEN:** Create `.github/actions/clausecheck-audit/action.yml` and `.github/workflows/compliance-gate.yml` (reusing verified SHA-40 pins from `ci.yml` plus verified SHA-40 pins for `github/codeql-action/upload-sarif` and `actions/github-script`); update `ADR-0007` status from `Proposed` to `Accepted` in `docs/adr/0007-mcp-dual-transport-and-compliance-artifact-export.md` and `docs/adr/0000-index.md`; update `README.md` in English with Sprint 5 MCP server, SARIF/transparency generators, reusable CI workflow commands, security baseline updates, and Roadmap checklist.
    - **REFACTOR:** Run full static security checks (`bandit`, `pip-audit`, `ruff`) to ensure clean baseline.
  - **Verification:** `uv run pytest tests/unit/test_container_and_ci_security.py -v`; `uv run bandit -c pyproject.toml -r src -ll`; `uv run ruff check .`

---

## Phase 5: Integration & Per-Surface E2E Verification (`tests/integration/`, `tests/e2e/`)

- [x] **TASK-11:** Add integration test suite verifying MCP server tools wired to real `PostgresNormativeRepository`, `LangGraphAuditEngine`, `GenerateComplianceArtifactsUseCase`, and `CompositeTelemetryAdapter` (`surface="mcp"`)
  - **Files:** `tests/integration/test_mcp_and_artifacts_integration.py`
  - **Covers:** `[REQ-04]`, `[REQ-06]`, `[REQ-07]`, `[REQ-10]`, `AC-05`, `AC-07`, `AC-08`, `AC-11`
  - **TDD Steps:**
    - **RED:** Create `tests/integration/test_mcp_and_artifacts_integration.py` (using existing PostgreSQL integration fixtures in `tests/integration/conftest.py`) asserting: (1) `query_regulations` enforces PostgreSQL CTE multi-tenant isolation (`tenant_a` sees `public_law` + `tenant_a`, zero `tenant_b` leakage) and bi-temporal `as_of_date` filtering; (2) `audit_repository_snapshot` executes real retrieval + stubbed LLM + fail-closed citation verification + bundled SARIF v2.1.0, Model Card, and Art. 50 Notice generation; (3) `CompositeTelemetryAdapter` records `surface="mcp"` metrics with bounded labels and zero raw `internal_policy` or secret leakage; and (4) deterministic DB cleanup.
    - **GREEN:** Verify full integration suite passes against PostgreSQL (`tests/integration/`).
    - **REFACTOR:** Ensure zero test flakiness or shared state between tests.
  - **Verification:** `uv run pytest tests/integration/test_mcp_and_artifacts_integration.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-12:** Add per-surface `@pytest.mark.e2e` suites for real `uv run` MCP `stdio` subprocess (`tests/e2e/test_mcp_server_e2e.py`) and real `uv run` CLI SARIF/transparency/exit-code-`2` pipeline (`tests/e2e/test_sarif_and_artifacts_e2e.py`)
  - **Files:** `tests/e2e/test_mcp_server_e2e.py`, `tests/e2e/test_sarif_and_artifacts_e2e.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-04]`, `[REQ-06]`, `[REQ-07]`, `[REQ-08]`, `[REQ-10]`, `[REQ-11]`, `AC-02`, `AC-03`, `AC-05`, `AC-07`, `AC-08`, `AC-09`, `AC-11`, `AC-12`
  - **TDD Steps:**
    - **RED:** Create:
      1. `tests/e2e/test_mcp_server_e2e.py` (`@pytest.mark.e2e`): spawns real `uv run python -m infrastructure.entrypoints.mcp.server` over `stdio` (with `SECURITY_AUDIT_STREAM=stdout` set in env to prove forced `stderr` isolation and synthetic secret in env to prove zero leakage), connects via `mcp.client.stdio` + `ClientSession`, verifies `list_tools()`, invokes `prefilter_repository_snapshot`, `generate_compliance_artifacts`, `audit_repository_snapshot` (clean repo `€0` short-circuit + DB-backed `query_regulations` with `pytest.skip` only if PostgreSQL unavailable), tests out-of-root path traversal denial + invalid `tenant_id` rejection, asserts clean JSON-RPC `stdout`, zero secret leakage in `stdout`/`stderr`/responses, and deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
      2. `tests/e2e/test_sarif_and_artifacts_e2e.py` (`@pytest.mark.e2e`): runs real `uv run python -m infrastructure.entrypoints.cli.audit` subprocesses with `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`, and `--fail-on-risk`, verifying valid SARIF v2.1.0 JSON, grounded Model Card / Art. 50 / `<!-- clausecheck-compliance-summary -->` PR summary, artifact persistence BEFORE exit code `2` on triggered gate, clean JSON `stdout`, zero secret leakage across files/`stdout`/`stderr`, and deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
    - **GREEN:** Run full E2E, unit, integration, and security gates until all pass cleanly.
    - **REFACTOR:** Confirm `uv run pytest -v`, `uv run pytest tests/e2e -m e2e -v`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run bandit -c pyproject.toml -r src -ll`, and `uv run pip-audit --strict --skip-editable` all exit `0`.
  - **Verification:** `uv run pytest tests/e2e/test_mcp_server_e2e.py tests/e2e/test_sarif_and_artifacts_e2e.py -m e2e -v`; `uv run pytest -v`; `uv run mypy src`; `uv run ruff check .`; `uv run bandit -c pyproject.toml -r src -ll`; `uv run pip-audit --strict --skip-editable`
