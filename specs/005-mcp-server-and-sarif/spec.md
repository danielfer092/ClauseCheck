# Feature Specification: MCP Server, Transparency Generators, SARIF v2.1.0 & Reusable CI/CD Gate (`005-mcp-server-and-sarif`)

## 1. Context & Goal

### Problem Statement
Sprints 1–4 established ClauseCheck's pure hexagonal core (`ADR-0001`), bi-temporal PostgreSQL/`pgvector` hybrid RRF legal retrieval (`ADR-0002`), zero-cost deterministic AST/manifest pre-filter (`ADR-0004`), stateful LangGraph compliance audit engine with random-nonce XML guardrails and fail-closed citation grounding (`ADR-0005`), and privacy-preserving observability with an unsampled security audit trail (`ADR-0006`) across the local CLI and hardened FastAPI REST API.

However, ClauseCheck still lacks **Shift-Left IDE delivery** and **CI/CD compliance artifact automation**:
1. **No IDE / Agentic Protocol Surface:** Developers working in Claude Code, OpenCode, Cursor, or Antigravity cannot invoke ClauseCheck natively before committing, nor query active multi-tenant regulations or run aggregated repository snapshots from their IDE.
2. **SDK v2 Compatibility Gap:** `pyproject.toml` declares `mcp>=1.2.0` and `uv.lock` resolves `mcp==2.3.0`, where `mcp.server.fastmcp.FastMCP` was removed in favor of `mcp.server.mcpserver.MCPServer`.
3. **No Deterministic Legal Documentation or SARIF Export:** Verified `AuditReport` outputs cannot yet be serialized deterministically into OASIS **SARIF v2.1.0** for GitHub Code Scanning or transformed into grounded **Model Cards / System Cards** and **EU AI Act Article 50 Transparency Notices**.
4. **No Reusable CI/CD Compliance Gate:** Repositories lack a hardened, reusable GitHub Action / workflow that runs ClauseCheck, uploads SARIF annotations to Code Scanning, posts a sanitized PR summary comment, and blocks merges fail-closed on critical compliance risks.

**Goal:** Deliver ClauseCheck's **Shift-Left MCP Server** (built natively on `mcp.server.mcpserver.MCPServer` from `mcp==2.3.0` without downgrading to `mcp<2`), **pure domain deterministic SARIF v2.1.0 and EU AI Act Art. 50 / Model Card generators**, **CLI artifact export & fail-closed gate flags**, **hardened reusable GitHub Actions CI/CD integration**, **zero-friction agentic client templates**, and **day-1 `TelemetryPort` (`surface="mcp"`) observability** with per-surface E2E verification.

### Traceability
- **Master Spec:** `specs/000-master-spec.md` — Sections 2.5–2.7 (MCP Server, Legal Doc Generator & SARIF Export, CI/CD Integration), Section 4 (Architecture & Coding Rules), Section 5 (Tech Stack), and Section 6 (Sprint 5 — Shift-Left Integration & Artifacts).
- **Orchestrator Policy:** `.agent/rules/00-sdd-orchestrator.md` (Section 1 — Hexagonal Purity, Secure Coding Invariants, E2E Testing Standard; Section 2 — SDD Gates & ADR Policy).
- **Binding ADRs & Threat Model:**
  - `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal Architecture & AST-Enforced Domain Purity)
  - `docs/adr/0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md` (Multi-Tenant & Bi-Temporal Legal Filtering)
  - `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-Cost `€0` Pre-Filter & Immutable `needs_human_review`)
  - `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` (Random-Nonce XML Guardrails & Fail-Closed Citation Grounding)
  - `docs/adr/0006-privacy-preserving-observability.md` (Privacy-Preserving Observability, Scrubber & `surface="mcp"` Rollout)
  - **Planned ADR (to be authored in `sdd-design`):** `docs/adr/0007-mcp-dual-transport-trust-boundary-and-compliance-artifacts.md` (*MCP Dual-Transport Trust Boundary & Deterministic Compliance Artifact Export*)
  - `docs/security/threat-model.md`

---

## 2. Scope & Non-Goals

### In Scope (Sprint 5)
1. **MCP Server (`mcp.server.mcpserver.MCPServer`, `mcp==2.3.0`):** Local `stdio` primary transport with strict `stdout` JSON-RPC purity (`stderr`-only logging and security audit emission) and transport-decoupled architecture prepared for remote Streamable HTTP (`streamable_http_app`, `ResourceSecurity`, and fail-closed `token_verifier` seam).
2. **Dual-Transport Trust Boundary:** Strict authorized-workspace confinement for `repository_path` in local `stdio` mode (anti-traversal, anti-control-char/NUL, anti-escaping-symlink) and unconditional prohibition of server-side filesystem scanning (`repository_path`) in remote transport mode (accepting only `inline_payload` or `prefilter_assessment`).
3. **High-Level Aggregated MCP Tools (*Snapshot* Ergonomics):** `audit_repository_snapshot`, `prefilter_repository_snapshot`, read-only `query_regulations` (multi-tenant + temporal), and `generate_compliance_artifacts` (SARIF v2.1.0, Model Card, Art. 50 Notice) minimizing multi-turn agent chaining.
4. **Zero-Friction IDE/Agent Client Templates:** Ready-to-use, secret-free MCP configuration templates in-repo for **Claude Code**, **OpenCode**, and **Cursor / Antigravity**.
5. **Pure Domain SARIF v2.1.0 & Transparency Generators (`src/domain/`):** Deterministic OASIS SARIF v2.1.0 serializer, Model Card / System Card Markdown generator, EU AI Act Art. 50 Transparency Notice Markdown generator, and sanitized PR summary Markdown generator grounded strictly in `citation_verified=True` findings and preserving `needs_human_review`.
6. **Hexagonal Purity Gate Update:** Extend `tests/unit/test_domain_purity.py` (`FORBIDDEN_DOMAIN_IMPORTS`) to explicitly forbid `"mcp"` in `src/domain/` (while `src/application/` remains guarded by its strict allowlist).
7. **CLI Artifact Export & Fail-Closed CI Gate:** Extend `src/infrastructure/entrypoints/cli/audit.py` with artifact export flags (`--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`) and configurable fail-closed exit code gating (`--fail-on-risk`).
8. **Hardened Reusable GitHub Action / Reusable Workflow:** 40-char SHA-pinned actions, least-privilege `permissions`, `env:`-bound inputs (zero shell injection), SARIF upload to GitHub Code Scanning, idempotent sanitized PR commenting, and fail-closed merge blocking.
9. **Day-1 `TelemetryPort` Instrumentation (`surface="mcp"`, `ADR-0006`):** Low-cardinality spans/metrics, unsampled `stderr` security audit events for MCP boundary violations, and fail-closed privacy scrubbing with zero raw code/secret/query leakage.
10. **Per-Surface E2E Coverage (`@pytest.mark.e2e`):** Real `uv run` MCP `stdio` subprocess client-server E2E suite plus real `uv run` CLI SARIF/transparency/fail-closed gate E2E suite.

### Non-Goals (Explicitly Deferred)
- **Production Cloud Hosting of Remote MCP HTTP Server, OAuth2/OIDC Identity Infrastructure (`OAuthAuthorizationServerProvider` / JWKS), Off-Host SIEM/WORM Shipping, PostgreSQL `pgaudit`, and 20-Case Ragas Evaluation Suite** — deferred to **Sprint 6** *(Sprint 5 establishes the transport-decoupled remote factory, `ResourceSecurity`, and fail-closed `token_verifier` seam without deploying cloud auth infrastructure)*.
- **Auto-Remediation Executable `git diff` PR Patches, Signed `.compliance-ignore.json` Exception Baselines, and Non-Python AST Scanners (TypeScript/JavaScript/Java)** — deferred to **Phase 2 (Post-Thesis)**.
- **Emitting Unverified (`citation_verified=False`) Findings into SARIF, Model Cards, Art. 50 Notices, or PR Comments** — permanently out of scope and strictly forbidden.

---

## 3. Functional Requirements

#### `[REQ-01]` Pure Domain Artifact Modules & Hexagonal Purity (`ADR-0001`)
- Pure deterministic serializers and generators for **SARIF v2.1.0**, **Model Card / System Card**, **EU AI Act Art. 50 Transparency Notice**, and **PR Compliance Summary** MUST reside in `src/domain/` using only Python stdlib (zero I/O, zero `os`, `sys`, `pathlib`, `subprocess`, or network clients) and pure `pydantic`.
- Application use cases orchestrating read-only regulatory lookup (`QueryNormativeCorpusUseCase`) and compliance artifact export (`GenerateComplianceArtifactsUseCase`) MUST reside in `src/application/` and depend exclusively on `src/domain/`, Python stdlib, and `pydantic`.
- `tests/unit/test_domain_purity.py` MUST add `"mcp"` to `FORBIDDEN_DOMAIN_IMPORTS` so no module under `src/domain/` or `src/application/` can import the `mcp` SDK.

#### `[REQ-02]` `MCPServer` (`mcp==2.3.0`) Entrypoint & Absolute `stdio` Stream Purity
- The MCP server entrypoint under `src/infrastructure/entrypoints/mcp/` MUST be built directly on `mcp.server.mcpserver.MCPServer` (`mcp==2.3.0`, without downgrading to `mcp<2`).
- Primary local execution transport MUST be `stdio` (`run_stdio_async`), invocable via `uv run python -m infrastructure.entrypoints.mcp.server`.
- **Absolute `stdout` Purity Invariant:** When running over `stdio`, `stdout` MUST carry exclusively valid MCP JSON-RPC frames.
  - Server startup MUST configure all application and third-party logging handlers to write strictly to `stderr`.
  - Server startup MUST force `SecurityAuditEmitter` to `stderr` (or optional rotating file confined to `logs/`) even if `SECURITY_AUDIT_STREAM=stdout` is present in the environment, so unsampled security audit JSON lines can never interleave with JSON-RPC frames on `stdout`.
  - Zero bare `print()` statements targeting `stdout` are permitted anywhere along the MCP server execution path.

#### `[REQ-03]` Dual-Transport Trust Boundary & Workspace Path Confinement (`ADR-0007`)
- The MCP server composition root MUST explicitly distinguish `transport_mode: Literal["stdio", "streamable_http"]` while reusing the same application use cases and pure domain services.
- **Local `stdio` Path Confinement:**
  - When `repository_path` is provided in `stdio` mode, the server MUST resolve an explicit authorized workspace root (`MCP_ALLOWED_ROOT`, defaulting to the configured/current working directory) and verify that:
    1. `repository_path` contains no NUL bytes (`\x00`) or ASCII control characters (`0x00–0x1F`, `0x7F`),
    2. the resolved target directory exists, is a directory, and satisfies `resolved_target.is_relative_to(resolved_allowed_root)`, and
    3. no symlink component escapes `resolved_allowed_root`.
  - Any violation MUST fail closed before invoking `LocalRepositoryScanner`, returning a sanitized error message without revealing host filesystem details and recording a `security.mcp.path_denied` audit event.
- **Remote `streamable_http` Zero-Filesystem & Auth Seam Invariant:**
  - In `streamable_http` mode, any tool invocation supplying `repository_path` MUST be rejected fail-closed (`security.mcp.remote_path_forbidden`); remote mode MUST accept ONLY bounded `inline_payload` or precomputed `prefilter_assessment` inputs (zero server disk scanning, mirroring FastAPI's `ADR-0005` boundary).
  - The `streamable_http` server builder MUST configure `ResourceSecurity(reject_path_traversal=True, reject_absolute_paths=True, reject_null_bytes=True)`, expose a `token_verifier` / authentication hook seam compatible with `MCPServer`, and refuse unauthenticated remote startup when `ENVIRONMENT="production"` (fail-closed startup error, ready for Sprint 6 OAuth2/OIDC hardening).

#### `[REQ-04]` High-Level Aggregated MCP Tools (*Snapshot* Ergonomics)
- Register focused, high-level MCP tools designed to minimize chained agent tool calls while returning structured, machine-readable JSON payloads:
  1. **`audit_repository_snapshot`:** Executes a grounded compliance audit (`RunComplianceAuditUseCase` with `surface="mcp"`, preserving `€0` short-circuiting unless `force_llm_audit=True`) using `repository_path` (local `stdio` only), `inline_payload`, or `prefilter_assessment`, plus optional bundled deterministic exports (`include_sarif: bool = False`, `include_model_card: bool = False`, `include_transparency_notice: bool = False`). Returns verified `AuditReport` data, `overall_risk_level`, `grounding_status`, `needs_human_review`, `short_circuited`, and any requested artifacts in one atomic call.
  2. **`prefilter_repository_snapshot`:** Executes zero-cost (`€0`) deterministic static pre-filtering (`RunPrefilterScanUseCase` in local `stdio` or `InlineArtifactScanner` in-memory) with zero database or LLM calls, returning `PrefilterAssessment` signals, Shadow AI flags, candidate regulatory tags, and `needs_human_review` escalation reasons.
  3. **`query_regulations`:** Executes read-only temporal hybrid search against `NormativeRepository` (`QueryNormativeCorpusUseCase`) taking validated `tenant_id`, bounded `query` text (non-empty, max length enforced), optional `as_of_date` (`YYYY-MM-DD`, defaulting to current UTC date), and bounded `limit` (`1..20`, default `5`). Returns active normative clauses (`chunk_id`, `norm_name`, `article_ref`, `hierarchy_level`, `source_type`, `valid_from`, `valid_until`, `cross_references`, and sanitized excerpt) strictly enforcing `(tenant_id = :tenant_id OR source_type = 'public_law')`.
  4. **`generate_compliance_artifacts`:** Deterministically generates any requested combination of **SARIF v2.1.0**, **Model Card / System Card** Markdown, and **EU AI Act Art. 50 Transparency Notice** Markdown directly from a validated `AuditReport` payload (plus optional system metadata) with zero LLM invocations and zero filesystem writes.
- Every tool MUST validate `tenant_id` against `^[a-zA-Z0-9_-]{1,64}$`, parse ISO dates strictly, enforce bounded payload limits, and scrub all surfaced error strings via `scrub_text` so secrets, DB credentials, or internal tracebacks never reach MCP clients.

#### `[REQ-05]` Zero-Friction Agentic Client Configuration Templates
- Provide ready-to-use, secret-free MCP configuration templates and concise usage instructions in the repository (e.g., `docs/mcp/`):
  1. **Claude Code** (`.mcp.json` and `claude mcp add` command snippet),
  2. **OpenCode** (`opencode.json` `mcp` entry), and
  3. **Cursor / Antigravity** (`mcp.json` / `mcp_config.json` `mcpServers` entry).
- Templates MUST launch ClauseCheck in `stdio` mode via `uv run`, pass explicit placeholder `MCP_ALLOWED_ROOT` and environment variable placeholders (e.g., `${DATABASE_URL}` / `.env` reference), and contain **zero** hardcoded API keys, credentials, or user-specific absolute paths.

#### `[REQ-06]` Pure Domain OASIS SARIF v2.1.0 Exporter
- Implement a pure deterministic SARIF v2.1.0 exporter in `src/domain/` accepting an `AuditReport` (and optional tool version/information URI) and returning a JSON-serializable OASIS SARIF v2.1.0 document:
  - Top-level fields: `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`, `"version": "2.1.0"`, `"runs": [...]`.
  - `runs[0].tool.driver`: `name="ClauseCheck"`, `version`, `informationUri`, and deterministic deduplicated `rules[]` derived from verified findings (`id` = stable canonical rule identifier from `violated_clause_ref`, `shortDescription`, `defaultConfiguration.level`, and rule `properties` carrying `violated_clause_ref`, `version_date`, `chunk_id`).
  - **Fail-Closed Verification Guard:** Every finding serialized into `runs[0].results[]` MUST satisfy `finding.citation_verified is True` with non-null `chunk_id` and `version_date`; passing any unverified finding MUST raise `UnverifiedCitationError`.
  - **Deterministic Risk-to-SARIF Severity Mapping:**
    - `RiskLevel.UNACCEPTABLE` -> `"error"`
    - `RiskLevel.HIGH` -> `"error"`
    - `RiskLevel.LIMITED` -> `"warning"`
    - `RiskLevel.MINIMAL` -> `"note"`
  - **Safe Relative POSIX Path Normalization:** Every `AuditFinding.source_file` MUST be normalized to a safe relative POSIX URI (`artifactLocation.uri` using `/` separators and stripping leading `./`). Any `source_file` containing `..` traversal segments, absolute paths (`/etc/...`, `C:\...`), Windows drive prefixes, URI schemes (`file://`, `http://`), or NUL/control characters MUST be deterministically neutralized or rejected so SARIF never emits unsafe paths or host directory leaks.
  - **Line Regions & Fingerprints:** Include `physicalLocation.region.startLine = finding.line_number` whenever `line_number >= 1`, and attach deterministic `partialFingerprints` (`primaryLocationLineHash` computed via SHA-256 over normalized `ruleId`, normalized `uri`, `line_number`, and `chunk_id`) for stable GitHub Code Scanning deduplication across commits.
  - **Traceability Metadata & Sanitization:** Populate `runs[0].properties` and per-result `properties` with `audit_date`, `overall_risk_level`, `grounding_status`, `needs_human_review`, `short_circuited`, `rejected_findings_count`, `chunk_id`, `version_date`, `citation_verified`, and `required_artifact`. Sanitize/scrub `message.text` so no raw `.env` tokens or credentials leak into SARIF files.

#### `[REQ-07]` Pure Domain Transparency Generators (Model Card / System Card & EU AI Act Art. 50 Notice)
- Implement pure deterministic Markdown generators in `src/domain/` consuming `AuditReport` (and its embedded `PrefilterAssessment`):
  1. **Model Card / System Card Generator:** Emits structured Markdown sections covering:
     - System Overview (`repository_name`, `audit_date`, `scanned_python_files`, detected AI libraries/providers and Shadow AI signals from `PrefilterAssessment.signals`, and sanitized `ai-manifest.yaml` intent metadata when available),
     - Compliance & Risk Posture (`overall_risk_level`, `grounding_status`, `short_circuited`, `needs_human_review`, `escalation_reasons`, `rejected_findings_count`),
     - Grounded Compliance Findings & Required Artifacts (strictly from `AuditReport.findings` where `citation_verified=True`, displaying `risk_level`, safe relative `source_file`, `line_number`, `violated_clause_ref`, `chunk_id`, `version_date`, `required_artifact`),
     - Normative Provenance Ledger (`retrieved_provenance` showing `chunk_id`, `norm_name`, `article_ref`, `source_type`, `hierarchy_level`, `version_date`), and
     - Mandatory Human Review Warning Banner whenever `needs_human_review=True` or `grounding_status != "VERIFIED"`.
  2. **EU AI Act Article 50 Transparency Notice Generator:** Emits structured Markdown covering:
     - Automated AI System Disclosure Notice (aligned with EU AI Act Art. 50 obligations),
     - Detected AI Capabilities, External Providers & Interaction Surfaces (derived strictly from `PrefilterAssessment` and verified findings),
     - Grounded Legal Basis & Citations (only `citation_verified=True` clauses with `chunk_id` and `version_date`),
     - Limitations, Human Oversight & Escalation Status (`needs_human_review`, `escalation_reasons`), and
     - Explicit Non-Legal-Advice / Mandatory Human Sign-Off disclaimer when escalation flags are active.
- **Injection & Secret Hardening:** Both generators (and the PR summary Markdown generator) MUST deterministically escape raw HTML tags (`<`, `>`), Markdown link/table breakouts, control characters, and GitHub Actions workflow command tokens (`::error::`, `::warning::`, `::notice::`, `::set-output`, `::add-mask`, `::save-state`) in untrusted fields (`repository_name`, `evidence`, `explanation`, `escalation_reasons`, manifest/README metadata), and infrastructure export boundaries MUST pass generated text through `scrub_text` before output/storage.

#### `[REQ-08]` Deterministic CLI Export & Fail-Closed CI Gate
- Extend `src/infrastructure/entrypoints/cli/audit.py` with optional, backwards-compatible flags reusing the same application use cases and pure domain generators:
  - `--sarif-out <path>`: writes scrubbed SARIF v2.1.0 JSON to disk,
  - `--model-card-out <path>`: writes scrubbed Model Card Markdown to disk,
  - `--transparency-notice-out <path>`: writes scrubbed EU AI Act Art. 50 Transparency Notice Markdown to disk,
  - `--pr-comment-out <path>`: writes scrubbed, workflow-command-safe PR Compliance Summary Markdown to disk,
  - `--fail-on-risk <UNACCEPTABLE|HIGH|LIMITED|NONE>` (default `NONE`).
- **Fail-Closed Exit Code Semantics:**
  - Exit `0`: audit succeeded and did not trigger `--fail-on-risk`.
  - Exit `1`: invalid CLI arguments, validation/domain error, or operational error (redacted on `stderr`).
  - Exit `2`: compliance gate blocked when `--fail-on-risk != NONE` and EITHER (a) `AuditReport.overall_risk_level` meets or exceeds the configured threshold (`UNACCEPTABLE > HIGH > LIMITED > MINIMAL`), OR (b) `AuditReport.grounding_status == "FAILED"` (fail-closed on ungrounded audit).
- Every output path MUST reject NUL bytes and ASCII control characters; writing artifact files MUST still preserve clean JSON `AuditReport` output on `stdout` and `stderr`-only audit logs.

#### `[REQ-09]` Hardened Reusable GitHub Action & Reusable Workflow
- Add a reusable CI/CD workflow (`.github/workflows/compliance-gate.yml` triggered via `on: workflow_call`) and/or composite GitHub Action (`.github/actions/clausecheck-audit/action.yml`) providing:
  - Typed inputs: `tenant-id`, `audit-date` (optional), `fail-on-risk` (default `"HIGH"`), `force-llm` (default `false`), `upload-sarif` (default `true`), `comment-pr` (default `true`), `generate-artifacts` (default `true`), `approved-providers` (optional), and secret bindings via `secrets:` (never echoed).
  - Execution of ClauseCheck CLI generating SARIF v2.1.0, Model Card, Art. 50 Notice, and PR summary Markdown, capturing exit code `2` so SARIF upload and PR commenting still execute before failing the job.
  - Upload of SARIF v2.1.0 to GitHub Code Scanning via `github/codeql-action/upload-sarif` (SHA-pinned) whenever the SARIF file exists (`if: always()`).
  - Idempotent PR summary comment creation/update identified by a deterministic hidden marker (`<!-- clausecheck-compliance-report -->`), restricted to `pull_request` contexts (never `pull_request_target` running untrusted head code).
  - **Supply-Chain & Injection Hardening:**
    - Every third-party action in `uses:` MUST be pinned to a full 40-character commit SHA with version comment.
    - Explicit least-privilege `permissions:` block (`contents: read`, `security-events: write`, `pull-requests: write` scoped strictly to what is needed).
    - `actions/checkout` MUST set `persist-credentials: false`.
    - Zero direct `${{ inputs.* }}` or `${{ github.event.* }}` interpolation inside `run:` shell blocks; all dynamic values MUST be bound via `env:` variables.

#### `[REQ-10]` Day-1 `TelemetryPort` Instrumentation (`surface="mcp"`, `ADR-0006`)
- Wire `TelemetryPort` (via `build_telemetry_adapter` / injectable test double) into the MCP server entrypoint and tool handlers with `surface="mcp"`.
- Wrap every MCP tool call in an isolated span (`clausecheck.mcp.tool` with bounded `mcp.tool_name`, `mcp.transport`, `outcome`) and pass `surface="mcp"` into `RunComplianceAuditRequest` so `clausecheck_audit_duration_seconds`, `clausecheck_audit_requests_total`, and stage histograms automatically track MCP usage.
- **Low-Cardinality & Privacy Scrubbing Invariant:** Never attach `repository_path`, raw `tenant_id`, raw query text, code excerpts, or `internal_policy` text to Prometheus/OTel metric labels or unscrubbed spans. Pseudonymize `tenant_id` in `SecurityAuditEvent` records via `pseudonymize_identifier` (`OBSERVABILITY_HMAC_KEY`).
- Emit unsampled `SecurityAuditEvent` records (`surface="mcp"`, forced to `stderr` in `stdio` mode) for:
  - `security.mcp.path_denied` (out-of-root / traversal / symlink escape / control chars in `repository_path`),
  - `security.mcp.remote_path_forbidden` (`repository_path` supplied in remote `streamable_http` mode),
  - `allowlist_422` (invalid `tenant_id` or malformed input),
  - `ast_dos` (scanner AST recursion/syntax bomb warnings), and
  - `capture_exception` on unexpected/upstream failures.
- Flush and shut down `TelemetryPort` cleanly on MCP server shutdown (fail-open if external collectors are unreachable).

#### `[REQ-11]` Security Verification Gates & Per-Surface E2E Coverage (`@pytest.mark.e2e`)
- Unit and static verification tests MUST cover:
  - AST hexagonal purity (`tests/unit/test_domain_purity.py` forbidding `"mcp"` in `src/domain/` and `src/application/`),
  - SARIF v2.1.0 schema conformance, risk mapping, POSIX relative path normalization/traversal blocking, `partialFingerprints` determinism, secret scrubbing, and `UnverifiedCitationError` fail-closed guard,
  - Model Card, Art. 50 Notice, and PR Summary grounding, `needs_human_review` immutability, and HTML/Markdown/workflow-command escaping,
  - `MCPServer` tool contracts, local workspace confinement, symlink escape rejection, remote `repository_path` prohibition, `stdio` `stdout` purity, and `surface="mcp"` telemetry scrubbing/cardinality,
  - CI/Action YAML security audit (40-char SHA pinning, minimal `permissions`, zero raw `${{ inputs.* }}` / `${{ github.event.* }}` in `run:`, no `pull_request_target`, `persist-credentials: false`).
- **Per-Surface E2E Tests (`tests/e2e/`, `@pytest.mark.e2e`):**
  1. **MCP `stdio` Subprocess E2E (`tests/e2e/test_mcp_server_e2e.py`):** Spawns the real ClauseCheck MCP server as a `uv run` subprocess over `stdio`, connects with a real MCP client (`mcp.client.stdio` + `ClientSession`), lists tools, and invokes `prefilter_repository_snapshot`, `audit_repository_snapshot`, `query_regulations` (against real PostgreSQL/`pgvector`, using `pytest.skip` only if PostgreSQL is unreachable), and `generate_compliance_artifacts`. Explicitly asserts: (a) pure JSON-RPC `stdout` with zero interleaved logs or audit JSON, (b) zero secret leakage (`.env`, API keys, DB URIs) in `stdout`/`stderr`/tool responses, (c) security boundaries (out-of-root path traversal denied, invalid `tenant_id` rejected, tenant isolation on `query_regulations`), and (d) deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
  2. **CLI SARIF & Transparency E2E (`tests/e2e/test_sarif_and_artifacts_e2e.py`):** Runs real `uv run` subprocesses of `cli.audit` with `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`, and `--fail-on-risk`, asserting valid SARIF v2.1.0 JSON, grounded Markdown artifacts, clean JSON `stdout`, zero secret leakage across files/`stdout`/`stderr`, fail-closed exit code `2` on critical risk / failed grounding, and deterministic `finally` cleanup.
- All project verification gates (`ruff check .`, `ruff format --check .`, `mypy src`, `test_domain_purity.py`, `bandit -c pyproject.toml -r src -ll`, `pip-audit --strict --skip-editable`, `pytest -v`, and `pytest tests/e2e -m e2e -v`) MUST pass with exit code `0`.

---

## 4. Security & Compliance Invariants

1. **Hexagonal Domain Purity (`ADR-0001`):** `src/domain/` and `src/application/` contain zero imports of `mcp`, `fastapi`, `langgraph`, `sqlalchemy`, `os`, `sys`, `pathlib`, or observability SDKs, enforced automatically by `tests/unit/test_domain_purity.py`.
2. **Deterministic Citation Grounding & Immutable Escalation (`ADR-0004`, `ADR-0005`):** SARIF results, Model Cards, Art. 50 Notices, and PR summaries MUST NEVER include unverified findings (`citation_verified=False`) and MUST NEVER suppress or clear `needs_human_review=True`.
3. **Multi-Tenant & Bi-Temporal Isolation (`ADR-0002`):** `query_regulations` and `audit_repository_snapshot` MUST validate `tenant_id` against `^[a-zA-Z0-9_-]{1,64}$`, enforce `(tenant_id = :tenant_id OR source_type = 'public_law')`, and filter clauses strictly by `as_of_date`.
4. **Dual-Transport Zero-Trust Filesystem Boundary (`ADR-0007`):** Local `stdio` confines `repository_path` to `MCP_ALLOWED_ROOT` (blocking traversal, control chars, and escaping symlinks); remote `streamable_http` forbids `repository_path` unconditionally and requires fail-closed authentication in `production`.
5. **`stdio` Stream Purity & Fail-Closed Privacy (`ADR-0006`):** Under `stdio`, `stdout` emits exclusively MCP JSON-RPC frames; all logs and unsampled `SecurityAuditEvent` records go to `stderr` (or `logs/`) after `scrubber.py` redaction, with zero raw source code, `.env` secrets, or `internal_policy` content exported to telemetry.
6. **CI Supply-Chain & Anti-Injection Safety:** Zero unsafe Python primitives (`eval`, `exec`, `pickle`, `marshal`, unsafe `yaml.load`, `subprocess(..., shell=True)`), SHA-pinned GitHub Actions, `env:`-bound workflow inputs, and escaped Markdown/HTML/workflow commands in generated reports.

---

## 5. Acceptance Criteria (Given / When / Then)

#### `AC-01` Hexagonal Purity & `mcp` Import Prohibition (`[REQ-01]`, `[REQ-11]`)
- **Given** all Python modules under `src/domain/` and `src/application/`,
- **When** `uv run pytest tests/unit/test_domain_purity.py -v` runs,
- **Then** `"mcp"` is explicitly in `FORBIDDEN_DOMAIN_IMPORTS`, zero forbidden imports exist across `src/domain/` and `src/application/`, and SARIF/Model Card/Art. 50 generators execute with zero I/O or SDK dependencies.

#### `AC-02` `MCPServer` (`mcp==2.3.0`) Startup & Absolute `stdio` Purity (`[REQ-02]`)
- **Given** `mcp==2.3.0` (`mcp.server.mcpserver.MCPServer`) and an environment setting `SECURITY_AUDIT_STREAM=stdout`,
- **When** the ClauseCheck MCP server runs in `stdio` mode and handles tool calls and security events,
- **Then** `stdout` contains exclusively valid MCP JSON-RPC frames (parsable cleanly by `mcp.client.stdio`), while all operational logs and `clausecheck.security.audit` JSON lines emit exclusively to `stderr` (or confined `logs/`).

#### `AC-03` Local Workspace Confinement & Symlink/Traversal Rejection (`[REQ-03]`, `[REQ-10]`)
- **Given** `MCP_ALLOWED_ROOT` pointing to an authorized workspace directory,
- **When** an MCP tool receives `repository_path` containing `../outside`, an absolute path outside the root, a NUL/control character, or a symlink resolving outside the root,
- **Then** the request fails closed before scanning, returns a sanitized error without host path leaks, and emits a `security.mcp.path_denied` `SecurityAuditEvent` on `surface="mcp"`.

#### `AC-04` Remote `streamable_http` Zero-Filesystem & Fail-Closed Auth Seam (`[REQ-03]`, `[REQ-10]`)
- **Given** the MCP server configured in `streamable_http` transport mode,
- **When** a client invokes `audit_repository_snapshot` or `prefilter_repository_snapshot` with `repository_path`,
- **Then** the server rejects the request fail-closed (`security.mcp.remote_path_forbidden`) while still accepting valid `inline_payload` / `prefilter_assessment`; and starting remote mode in `ENVIRONMENT="production"` without a configured `token_verifier` fails closed at startup.

#### `AC-05` Aggregated MCP Snapshot Tools & Multi-Tenant Regulatory Lookup (`[REQ-04]`)
- **Given** a repository snapshot and a multi-tenant normative corpus containing `public_law`, `tenant_a` `internal_policy`, and `tenant_b` `internal_policy` chunks with staggered `valid_from` dates,
- **When** a client invokes `audit_repository_snapshot` (with `include_sarif=True`, `include_model_card=True`, `include_transparency_notice=True`), `prefilter_repository_snapshot`, `query_regulations(tenant_id="tenant_a", as_of_date=...)`, and `generate_compliance_artifacts`,
- **Then** each tool returns valid structured JSON in a single call, `prefilter_repository_snapshot` makes zero DB/LLM calls, `query_regulations` returns only active `public_law` and `tenant_a` clauses (zero `tenant_b` leakage), and invalid `tenant_id` values fail closed.

#### `AC-06` Zero-Friction Agentic Client Templates (`[REQ-05]`)
- **Given** the in-repo MCP client templates for Claude Code, OpenCode, and Cursor / Antigravity,
- **When** parsed as JSON/documentation and scanned for secrets or hardcoded paths,
- **Then** all three templates are syntactically valid, invoke ClauseCheck in `stdio` mode via `uv run`, include explicit `MCP_ALLOWED_ROOT` placeholders, and contain zero hardcoded credentials or user-specific absolute paths.

#### `AC-07` Deterministic OASIS SARIF v2.1.0 Export & Path Sanitization (`[REQ-06]`)
- **Given** an `AuditReport` with verified findings across `UNACCEPTABLE`, `HIGH`, `LIMITED`, and `MINIMAL` risk levels, synthetic secrets in `evidence`, and relative/adversarial `source_file` inputs,
- **When** the SARIF v2.1.0 exporter serializes the report,
- **Then** output conforms to SARIF `2.1.0`, maps `UNACCEPTABLE`/`HIGH` -> `error`, `LIMITED` -> `warning`, `MINIMAL` -> `note`, normalizes safe relative POSIX URIs while rejecting/neutralizing `..` and absolute paths, includes stable `partialFingerprints` and `chunk_id`/`version_date`/`needs_human_review` properties, scrubs synthetic secrets, and raises `UnverifiedCitationError` if any finding has `citation_verified=False`.

#### `AC-08` Grounded Model Card, EU AI Act Art. 50 Notice & Injection Escaping (`[REQ-07]`)
- **Given** an `AuditReport` with `needs_human_review=True`, verified findings, `retrieved_provenance`, and untrusted repository metadata containing `<script>alert(1)</script>`, Markdown breakouts, synthetic API keys, and `::error::fake` workflow commands,
- **When** the Model Card, EU AI Act Art. 50 Transparency Notice, and PR Summary generators run,
- **Then** all citations trace exclusively to verified findings (`chunk_id` + `version_date`), the human-review escalation banner is preserved, raw HTML/script tags and GitHub workflow commands are escaped/neutralized, and zero synthetic secrets appear in the output.

#### `AC-09` CLI Artifact Export & Fail-Closed Gate Exit Codes (`[REQ-08]`)
- **Given** `cli.audit` invoked with `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`, and `--fail-on-risk HIGH`,
- **When** the audit produces (a) `MINIMAL` + `VERIFIED`, (b) `HIGH` + `VERIFIED`, or (c) `MINIMAL` + `grounding_status="FAILED"`,
- **Then** case (a) exits `0`, cases (b) and (c) exit `2` (fail-closed gate), all four artifact files are written and scrubbed cleanly, and `stdout` remains valid pure `AuditReport` JSON.

#### `AC-10` Hardened Reusable GitHub Action / Workflow Security (`[REQ-09]`, `[REQ-11]`)
- **Given** `.github/workflows/compliance-gate.yml` (and `.github/actions/clausecheck-audit/action.yml` if present),
- **When** inspected by automated CI security unit tests,
- **Then** all third-party `uses:` entries are pinned to 40-char commit SHAs, explicit least-privilege `permissions:` are declared, `actions/checkout` sets `persist-credentials: false`, zero `pull_request_target` triggers exist, zero raw `${{ inputs.* }}` or `${{ github.event.* }}` expressions appear inside `run:` blocks, and SARIF upload runs with `if: always()`.

#### `AC-11` MCP `TelemetryPort` Instrumentation & Low-Cardinality Privacy (`[REQ-10]`)
- **Given** MCP tool invocations (`audit_repository_snapshot`, `query_regulations`, and a denied path traversal attempt) with `TelemetryPort` wired and `OBSERVABILITY_HASH_TENANT_ID=true`,
- **When** spans, metrics, and `SecurityAuditEvent` records are inspected,
- **Then** all metrics use `surface="mcp"` and bounded labels only (zero `repository_path`, raw `tenant_id`, or query text), `SecurityAuditEvent` uses HMAC-pseudonymized `tenant_hash`, no raw code/secrets/`internal_policy` text is emitted, and unreachable collectors degrade fail-open without breaking MCP tool calls.

#### `AC-12` Per-Surface E2E Verification (`[REQ-11]`)
- **Given** real `uv run` subprocesses for (a) the ClauseCheck MCP `stdio` server connected via `mcp.client.stdio` and (b) `cli.audit` with SARIF/transparency/gate flags (plus live PostgreSQL/`pgvector` when available),
- **When** `uv run pytest tests/e2e -m e2e -v` executes `tests/e2e/test_mcp_server_e2e.py` and `tests/e2e/test_sarif_and_artifacts_e2e.py`,
- **Then** both E2E suites verify pure `stdout` framing/JSON, zero secret leakage across `stdout`/`stderr`/files/responses, enforcement of path-traversal/tenant-isolation/fail-closed gate boundaries, and deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
