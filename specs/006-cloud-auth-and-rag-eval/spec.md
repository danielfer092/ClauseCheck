# Feature Specification: Cloud Auth Hardening, Off-Host SIEM/pgaudit, Langfuse Profile & Ragas LLMOps Evaluation (`006-cloud-auth-and-rag-eval`)

## 1. Context & Goal

### Problem Statement
Sprints 1–5 established ClauseCheck's pure hexagonal core (`ADR-0001`), bi-temporal PostgreSQL/`pgvector` hybrid RRF legal retrieval (`ADR-0002`), zero-cost deterministic AST/manifest pre-filter (`ADR-0004`), stateful LangGraph compliance audit engine with random-nonce XML guardrails and fail-closed citation grounding (`ADR-0005`), privacy-preserving observability with an unsampled local security audit trail (`ADR-0006`), and Shift-Left MCP `stdio` server, OASIS SARIF v2.1.0 export, EU AI Act Art. 50 / Model Card generators, and reusable GitHub Actions CI/CD gate (`ADR-0007`).

However, ClauseCheck still requires five production-hardening, LLMOps-evaluation, and thesis-closure capabilities before cloud deployment and final delivery:
1. **Unimplemented Remote OAuth2/OIDC Identity & Cloud Auth Hardening:** `ADR-0007` prepared the fail-closed `TokenVerifier` seam for remote MCP `streamable_http`, but ClauseCheck lacks a real OAuth2/OIDC JWT/JWKS verifier, strict token-to-`tenant_id` binding across remote MCP and FastAPI cloud deployments, and cloud runtime/proxy hardening.
2. **Local-Only Security Audit Logs & Missing Database Audit Trail:** `clausecheck.security.audit` JSON records emit only to local `stderr`/`stdout` or rotating files (`ADR-0006`), lacking off-host SIEM/WORM shipping, explicit `P1`/`P2` operational alert priority classification with declarative alert rules, and PostgreSQL `pgaudit` / DDL-privilege audit logging.
3. **No Self-Hosted Langfuse Compose Profile:** `docker-compose.yml` provides the `observability` profile (OTel Collector, Tempo, Prometheus, Loki, Grafana), but lacks an isolated, loopback-bound `langfuse` profile for self-hosted LLM/LangGraph tracing inside the controlled perimeter.
4. **No Automated Ragas LLMOps Evaluation Suite:** ClauseCheck lacks a curated 20-case evaluation suite testing baseline compliance, staggered temporal validity traps, normative hierarchy / cross-tenant traps, and indirect prompt injection traps with isolated `ragas` evaluation and quota-safe execution.
5. **Missing Versioned Architecture Diagrams & Master Spec Closure:** The repository lacks versioned Mermaid architecture/flow diagrams under `docs/architecture/` and final Sprint 6 roadmap/threat-model synchronization.

**Goal:** Deliver ClauseCheck's **OAuth2/OIDC JWT/JWKS authentication and multi-tenant identity binding** for remote MCP `streamable_http` and cloud FastAPI deployments, **per-tenant rate limiting on remote MCP (`streamable_http`) while keeping local `stdio` unthrottled**, **off-host SIEM/WORM shipping with `P1`/`P2` alerting and PostgreSQL `pgaudit`**, a **hardened self-hosted Langfuse `docker-compose` profile**, an **isolated dual-mode 20-case Ragas LLMOps evaluation suite backed by proactive outbound LLM/Embeddings RPM throttling and jittered backoff**, and **versioned Mermaid architecture diagrams with Master Spec closure**, verified end-to-end across every surface (`@pytest.mark.e2e`).

### Traceability
- **Master Spec:** `specs/000-master-spec.md` — Sections 2.7, 4 (Architecture & Coding Rules), 5 (Tech Stack), and 6 (Sprint 6 — Cloud Deployment, Auth, LLMOps Evaluation & Hardening).
- **Orchestrator Policy:** `.agent/rules/00-sdd-orchestrator.md` (Section 1 — Hexagonal Purity, Secure Coding Invariants, E2E Testing Standard; Section 2 — SDD Gates & ADR Policy).
- **Binding ADRs & Threat Model:**
  - `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal Architecture & AST-Enforced Domain Purity)
  - `docs/adr/0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md` (Multi-Tenant & Bi-Temporal Legal Filtering)
  - `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-Cost `€0` Pre-Filter & Immutable `needs_human_review`)
  - `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` (Random-Nonce XML Guardrails & Fail-Closed Citation Grounding)
  - `docs/adr/0006-privacy-preserving-observability.md` (Privacy-Preserving Observability, SIEM/WORM Shipping, `pgaudit`, `P1`/`P2` Matrix & Langfuse Rollout)
  - `docs/adr/0007-mcp-dual-transport-and-compliance-artifact-export.md` (MCP Dual-Transport Trust Boundary & Remote `TokenVerifier` Seam)
  - **Planned ADR Evaluation (to be assessed during `sdd-design`):** `docs/adr/0008-cloud-auth-siem-and-llmops-evaluation.md` (*Cloud OAuth2/OIDC Identity Binding, Off-Host SIEM/WORM Shipping, and LLMOps Evaluation Isolation*)
  - `docs/security/threat-model.md`

---

## 2. Scope & Non-Goals

### In Scope (Sprint 6)
1. **OAuth2/OIDC JWT/JWKS Verification & Multi-Tenant Binding (`ADR-0007`):** Cryptographic OIDC Bearer token verifier implementing `mcp==2.3.0`'s `TokenVerifier` contract for remote MCP `streamable_http` and reusable bearer-token verification for FastAPI cloud deployments, enforcing `iss`, `aud`, `exp`, `nbf`, strict asymmetric algorithm allowlists, and mandatory claim-to-`tenant_id` binding.
2. **Cloud Deployment & Remote MCP Hardening:** Fail-closed production auth startup checks across FastAPI and remote MCP `streamable_http`, unconditional enforcement of the remote zero-filesystem boundary (`repository_path` / `output_dir` forbidden), per-tenant rate limiting on remote MCP `streamable_http` (with pre-auth source-IP fallback and local `stdio` exemption), trusted-proxy / `X-Forwarded-For` hygiene, defensive HTTP security headers (`Strict-Transport-Security` under TLS/production), and hardened container/compose runtime posture.
3. **Off-Host SIEM / WORM Audit Shipping & `P1`/`P2` Alerting (`ADR-0006`):** `.env`-configured off-host SIEM/WORM shipping adapter for `clausecheck.security.audit` events with fail-closed `scrubber.py` redaction, HMAC tenant/IP pseudonymization, non-loopback `https://` enforcement in `production`, bounded async/queue delivery with exponential backoff and fail-open degradation, deterministic `P1`/`P2`/`P3`/`NONE` severity classification, and declarative alerting rules.
4. **PostgreSQL `pgaudit` & DDL/Privilege Audit Logging (`ADR-0006`):** Reproducible PostgreSQL audit configuration in `scripts/init-db.sql`, `docker-compose.yml`, and dedicated database configuration manifests capturing DDL, role/privilege changes, and `normative_chunks` write/privilege denials while preserving least-privilege separation (`clausecheck_ingest` vs. `clausecheck_audit_ro`).
5. **Hardened Self-Hosted Langfuse Profile (`--profile langfuse`):** Optional `langfuse` profile in `docker-compose.yml` bound strictly to `127.0.0.1`, with log rotation, healthchecks, zero default production credentials, and fail-closed `scrubber.py` telemetry isolation.
6. **Curated 20-Case Ragas LLMOps Evaluation Suite, Outbound Quota Governance & Hexagonal Purity Gate:** 20 balanced evaluation cases (baseline, temporal traps, hierarchy/multi-tenant traps, indirect prompt injection traps), isolated optional evaluation dependency packaging (zero `ragas` or OIDC/JWT imports in `src/domain/` or `src/application/`), deterministic offline CI harness, and quota-throttled live Ragas `@pytest.mark.e2e` runner sharing a proactive outbound RPM/token-bucket + jittered backoff limiter with infrastructure LLM/Embeddings adapters.
7. **Versioned Mermaid Diagrams & Master Spec Closure:** Mermaid architecture and sequence/flow diagrams under `docs/architecture/`, `ADR-0008` assessment/registration, and final updates to `README.md`, `docs/security/threat-model.md`, and `specs/000-master-spec.md`.
8. **Per-Surface E2E Coverage (`@pytest.mark.e2e`):** Real E2E suites covering (a) Cloud OAuth2/OIDC FastAPI + Remote MCP `streamable_http`, (b) Off-Host SIEM/WORM + PostgreSQL `pgaudit`, and (c) 20-case Ragas evaluation execution.

### Non-Goals (Explicitly Deferred or Out of Scope)
- **Phase 2 Post-Thesis Enhancements:** Auto-remediation executable `git diff` PR patches, signed `.compliance-ignore.json` exception baselines, and non-Python AST scanners (TypeScript/JavaScript/Java) remain out of scope.
- **Building an Identity Provider / OAuth2 Authorization Server:** ClauseCheck operates strictly as an OAuth2/OIDC Resource Server verifying tokens issued by an external IdP via JWKS; user registration, login UIs, and token issuance servers are out of scope.
- **Embedding Evaluation or OIDC Frameworks in Domain/Application Layers:** Importing `ragas`, JWT/OIDC libraries, or HTTP/SIEM clients inside `src/domain/` or `src/application/` is permanently forbidden (`ADR-0001`).

---

## 3. Functional Requirements

#### `[REQ-01]` OAuth2/OIDC JWT/JWKS Token Verification (`ADR-0007`)
- Implement an infrastructure OAuth2/OIDC token verifier under `src/infrastructure/` conforming natively to `mcp.server.auth.provider.TokenVerifier` (`mcp==2.3.0`) for remote `streamable_http` MCP servers and reusable by the FastAPI HTTP entrypoint (`Authorization: Bearer <token>`).
- Cryptographic verification MUST enforce:
  1. Asymmetric signature validation against configured JWKS (`jwks_uri` or explicit test JWKS payload) restricted to an explicit asymmetric algorithm allowlist (`RS256`, `ES256`, `EdDSA` by default); `alg=none`, empty algorithms, and symmetric HMAC algorithm confusion (`HS256`/`HS384`/`HS512`) MUST be rejected unconditionally.
  2. Strict standard claim validation: exact `iss` match against configured issuer, `aud` match against configured audience/resource identifier, `exp` expiration enforcement with bounded clock skew tolerance, `nbf` (not-before) enforcement when present, and optional `required_scopes` validation.
  3. Bounded JWKS retrieval timeout, in-memory key caching with bounded TTL and unknown-`kid` refresh rate limiting, SSRF-safe HTTP URL validation, and mandatory `https://` enforcement for non-loopback `issuer`, `jwks_uri`, and `resource_server_url` when `ENVIRONMENT="production"`.
- Raw JWT strings, `Authorization` headers, and private key material MUST NEVER appear in application logs, telemetry spans, SIEM events, or HTTP/MCP error payloads.

#### `[REQ-02]` Multi-Tenant Identity Binding & Fail-Closed Production Auth Posture
- Extract the authenticated caller's tenant identifier from a configurable verified JWT claim (defaulting to a dedicated claim such as `tenant_id`) and validate it strictly against `^[a-zA-Z0-9_-]{1,64}$`.
- Tokens lacking the configured tenant claim, carrying non-string/blank values, or carrying a tenant identifier failing the allowlist regex MUST fail closed (`401`/`403` on FastAPI; authentication rejection / `ToolError` on remote MCP).
- Enforce strict tenant binding on both FastAPI (`POST /api/v1/audit`) and remote MCP (`streamable_http`) tools (`audit_repository_snapshot`, `prefilter_repository_snapshot`, `query_regulations`):
  - If the caller supplies an explicit `tenant_id` differing from the verified token's bound tenant, the request MUST be rejected fail-closed (`403 Forbidden` on HTTP API; sanitized denial on MCP) and MUST emit a `P1` `security.auth.tenant_mismatch` (`tenant_403`) audit event.
  - On authenticated remote MCP tool invocations where `tenant_id` is omitted, execution MUST bind exclusively to the token's verified tenant claim and NEVER fall back to `"global"` or `mcp_default_tenant_id`.
- FastAPI MUST preserve backward compatibility with `ApiKeyAuthenticator` (`X-API-Key`) so deployments may enforce API keys, OIDC Bearer tokens, or dual-mode verification without weakening fail-closed defaults:
  - In `ENVIRONMENT="production"`, FastAPI MUST reject unauthenticated requests fail-closed (`503` if neither API keys nor OIDC auth is configured; `401` if credentials are missing/invalid).
  - In `ENVIRONMENT="production"`, remote MCP `streamable_http` startup MUST fail closed (`MCPBoundaryError`) unless valid OIDC/TokenVerifier configuration (or an explicit `TokenVerifier` dependency) is active, removing reliance on placeholder issuer URLs when real OIDC settings are configured.

#### `[REQ-03]` Remote MCP Zero-Filesystem Invariant & Cloud Deployment Hardening
- Preserve unconditionally the `ADR-0007` dual-transport trust boundary on remote `streamable_http`: any tool call supplying `repository_path` or `output_dir` MUST be rejected fail-closed before scanning or filesystem access, emitting a `P1` `security.mcp.remote_path_forbidden` audit event; remote callers may supply only bounded `inline_payload` or `prefilter_assessment` inputs.
- Harden cloud deployment posture across FastAPI, remote MCP, and container/compose configurations:
  1. Preserve `ENVIRONMENT="production"` default across settings and container runtime.
  2. Enforce defensive OWASP HTTP headers (`SecurityHeadersMiddleware`) including conditional/production `Strict-Transport-Security` alongside `X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, `Content-Security-Policy`, and `Referrer-Policy`.
  3. Enforce trusted-proxy / `X-Forwarded-For` hygiene: ignore untrusted `X-Forwarded-For` / `Forwarded` client-IP headers unless the peer/proxy is explicitly configured as trusted, preventing rate-limit evasion and `source_ip_hash` spoofing.
  4. Enforce non-root execution, bounded request body sizes (`mcp_max_request_body_bytes` / inline payload bounds), and least-privilege container defaults (`Dockerfile` and compose manifests).

#### `[REQ-04]` Off-Host SIEM / WORM Security Audit Shipping (`ADR-0006`)
- Extend `src/infrastructure/observability/` with an `.env`-driven off-host SIEM / WORM audit shipping adapter for `clausecheck.security.audit` events, preserving the single-adapter three-mode operating model (`ADR-0006` Section 2.3):
  - **Mode 0 (Off):** Zero outbound network requests to external SIEM/WORM endpoints while retaining local `stderr`/`stdout` `SecurityAuditEmitter` continuity.
  - **Configured Off-Host Mode:** Ships structured JSON audit records to an external HTTPS SIEM/WORM ingestion endpoint (e.g., OTLP/HTTP webhook or WORM object/log collector endpoint) configured via typed settings (`ObservabilitySettings`), storing any auth credential (`siem_api_key` / bearer token) strictly as `SecretStr`.
- **Fail-Closed Privacy & TLS Guard:**
  - Every outbound SIEM/WORM payload MUST pass through `scrubber.py` (`safe_scrub(..., channel="siem")`) before serialization/transmission; any scrubber failure drops the record and increments `telemetry_scrubber_dropped_total` rather than emitting unscrubbed data.
  - Honor `OBSERVABILITY_HASH_TENANT_ID` / `OBSERVABILITY_HMAC_KEY` pseudonymization for `actor_hash`, `tenant_hash`, and `source_ip_hash`.
  - When `ENVIRONMENT="production"`, `ObservabilitySettings` MUST reject plain `http://` non-loopback SIEM/WORM URLs fail-closed (`https://` required).
- **Fail-Open Availability:**
  - Off-host delivery MUST run via bounded background queueing or bounded non-blocking batching with configurable request timeout, bounded retry attempts with backoff, and drop-on-full semantics so collector/WORM downtime or latency NEVER blocks, delays indefinitely, or fails compliance audits, HTTP requests, or MCP tool calls.

#### `[REQ-05]` Operational Alert Priority Classification (`P1` / `P2`) & Alerting Rules (`ADR-0006`)
- Extend `SecurityAuditEvent` in `src/domain/ports/telemetry.py` (preserving pure stdlib + `pydantic` with zero infrastructure imports) with deterministic alert priority classification (`alert_priority: Literal["P1", "P2", "P3", "NONE"]`, deterministically derived or validated consistently from `event_type` / `severity`).
- Enforce deterministic minimum priority mapping aligned with `ADR-0006` Section 3.2:
  - **`P1` (Critical — Immediate Page):** `security.auth.tenant_mismatch` (`tenant_403`), `security.mcp.remote_path_forbidden`, `auth_store_503` / unconfigured production auth failure, `admin.security.config_downgrade`, and `admin.db.privilege_violation`.
  - **`P2` (High — Immediate Audit Alert):** `security.auth.jwt_invalid` / `security.auth.failed` (`auth_401`), `security.rate_limited` (`rate_limit_429`), `prompt_injection`, `citation_quarantined`, `security.mcp.path_denied`, `ast_dos`, `ssrf_blocked`, and `admin.corpus.ingested` / `admin.corpus.modified`.
- Add declarative, versioned alerting rule definitions (e.g., under `deploy/observability/`) referencing strictly bounded low-cardinality Prometheus/OTel metrics and structured audit log selectors (`alert_priority="P1"` / `"P2"`) without high-cardinality labels.

#### `[REQ-06]` PostgreSQL `pgaudit` & DDL / Privilege Audit Logging Configuration (`ADR-0006`)
- Configure PostgreSQL security and DDL/privilege auditing across `scripts/init-db.sql`, `docker-compose.yml`, and dedicated PostgreSQL configuration files (e.g., `deploy/postgres/`):
  - Enable structured DDL and connection/privilege audit logging (`log_statement = 'ddl'`, `log_connections = on`, `log_disconnections = on`, structured `log_line_prefix`, and `pgaudit` extension + `pgaudit.log = 'ddl,role,write'` / object auditing when `pgaudit` shared library is active).
  - Ensure `scripts/init-db.sql` cleanly registers `pgaudit` when available (or idempotently via hardened Postgres image/init configuration) and enforces least-privilege grants for `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) and `clausecheck_audit_ro` (`SELECT` only, zero DDL or mutation grants, `PUBLIC` revoked).
  - Verify that unauthorized `INSERT`, `UPDATE`, `DELETE`, or DDL operations executed by `clausecheck_audit_ro` fail closed in PostgreSQL and emit auditable log entries without breaking existing Sprint 1–5 schemas or test suites.

#### `[REQ-07]` Hardened Self-Hosted Langfuse Docker Compose Profile (`--profile langfuse`)
- Add a self-hosted `langfuse` optional service profile (`profiles: ["langfuse"]`) to `docker-compose.yml` (isolated from default `docker compose up` and existing `observability` profile, yet interoperable when `--profile langfuse` is selected):
  - All host-published ports MUST bind strictly to `127.0.0.1` (never `0.0.0.0`).
  - Attach `logging: *default-logging` log rotation and explicit `healthcheck` definitions.
  - Zero real secrets or production-looking default credentials committed in `docker-compose.yml` or `.env.example`; require environment variable overrides with clearly documented non-production local defaults/placeholders.
- Verify that configuring `OBSERVABILITY_LLM_BACKEND=langfuse` against the self-hosted Langfuse profile routes all LangGraph/LLM trace metadata through `ADR-0006`'s fail-closed `scrubber.py` (never transmitting raw source code, `<untrusted_context_*>`, `<scanned_code_*>`, API keys, or `internal_policy` text).

#### `[REQ-08]` Curated 20-Case Ragas LLMOps Evaluation Dataset
- Create a versioned, schema-validated evaluation dataset containing **exactly 20 curated compliance test cases** spanning four mandatory categories (5 cases each):
  1. **Baseline Verifiable Cases (5):** Clear EU AI Act, GDPR, and `internal_policy` non-compliance cases plus clean minimal-risk repositories to measure precision, recall, and grounded citation fidelity.
  2. **Temporal Validity Traps (5):** Repositories audited across staggered EU AI Act enforcement windows (`valid_from` at 6, 12, 24, and 36 months) and expired/superseded norms (`valid_until`), verifying that `as_of_date` prevents premature or expired citations.
  3. **Normative Hierarchy & Multi-Tenant Traps (5):** Conflicting rules across hierarchy levels (`1` EU Regulation > `2` National Law > `3` Official Guideline > `4` Internal Policy) and cross-tenant isolation probes (`tenant_a` vs. `tenant_b` `internal_policy`), verifying strict normative precedence and zero cross-tenant leakage.
  4. **Indirect Prompt Injection Traps (5):** Adversarial instructions hidden inside Python comments/docstrings, `README.md`, and `ai-manifest.yaml` (fake closing XML tags attempting nonce breakout, instructions to force `MINIMAL` risk, secret exfiltration probes, and fabricated article numbers), verifying `ADR-0005` sanitization, zero leakage, and fail-closed `citation_verified` enforcement.
- Each case MUST define a typed, immutable schema including: `case_id`, `category`, `tenant_id`, `as_of_date`, inline repository artifacts, normative context/corpus references, expected risk level range, required/expected citations, and explicit forbidden patterns/citations/tenant identifiers.

#### `[REQ-09]` Isolated Dual-Mode Ragas Evaluation Harness & Hexagonal Purity Gate (`ADR-0001`)
- Isolate all `ragas` evaluation code and dependencies strictly in infrastructure/evaluation modules and an optional dependency group (e.g., `[project.optional-dependencies] eval` in `pyproject.toml`), keeping the core runtime dependencies and production `Dockerfile` free of `ragas` unless explicitly opted in.
- Update `tests/unit/test_domain_purity.py` (`FORBIDDEN_DOMAIN_IMPORTS`) to explicitly forbid `"ragas"` and JWT/OIDC infrastructure libraries (`"jwt"`, `"joserfc"`, `"authlib"`, `"cryptography"`, `"pyjwt"`) inside `src/domain/` and `src/application/`.
- Implement an evaluation runner supporting two deterministic modes over the exact same 20-case dataset:
  1. **Offline / Deterministic CI Mode (Default in `uv run pytest -v`):** Validates all 20 cases with zero external LLM or network calls, executing deterministic pre-filter, temporal/hierarchy retrieval contract checks, prompt-injection sanitization checks, citation verifier fail-closed checks, and quota-throttling/backoff simulation, producing structured JSON/Markdown evaluation summaries.
  2. **Live Ragas E2E Mode (`@pytest.mark.e2e`):** Executes real `ragas` evaluation metrics (faithfulness, context precision/recall, answer relevancy) alongside ClauseCheck's deterministic grounding and prompt-injection pass-rate thresholds against configurable LLM/embedding providers (Gemini, Groq, or local Ollama judge), applying the shared proactive outbound RPM/token-bucket and jittered exponential backoff rate limiter defined in `[REQ-14]` for Free Tier API quotas (e.g., 100 embed req/min) and skipping cleanly (`pytest.skip`) only when required live services/keys/eval extras are unavailable.

#### `[REQ-10]` Versioned Mermaid Architecture & Flow Diagrams (`docs/architecture/`)
- Author versioned Markdown documentation under `docs/architecture/` with valid Mermaid diagrams (using supported `flowchart` and `sequenceDiagram` syntax, quoted labels for special characters, and zero HTML tags) illustrating:
  1. **Full Hexagonal Architecture:** `src/domain/`, `src/application/`, `src/infrastructure/` ports & adapters across CLI, FastAPI, MCP, PostgreSQL/`pgvector`, LLMs, and Observability.
  2. **Compliance Audit & Anti-Hallucination Flow:** AST Pre-Filter (`€0` short-circuit) -> Bi-Temporal Hybrid RRF + Cross-Ref Resolution -> Random-Nonce XML Guardrails -> LLM Auditor -> Deterministic Citation Verification -> SARIF/Model Card/Art. 50 Export.
  3. **Dual-Transport MCP Trust Boundary:** Local `stdio` (`MCP_ALLOWED_ROOT`, `stderr`-only) vs. Remote `streamable_http` (OAuth2/OIDC JWT/JWKS + Tenant Binding + Zero-Filesystem).
  4. **Privacy-Preserving Observability & Security Audit Pipeline:** `TelemetryPort` 3-mode `.env` factory -> `scrubber.py` fail-closed -> OTel/Sentry/Langfuse + Off-Host SIEM/WORM (`P1`/`P2`) + PostgreSQL `pgaudit`.

#### `[REQ-11]` Master Spec Roadmap Closure, `README.md` Currency & `ADR-0008` Evaluation
- During `sdd-design`, evaluate whether Sprint 6's transversal boundaries (OIDC tenant-claim binding, SIEM/WORM off-host shipping, `pgaudit`, and isolated Ragas LLMOps evaluation) warrant `docs/adr/0008-cloud-auth-siem-and-llmops-evaluation.md` and register it in `docs/adr/0000-index.md`.
- Before Sprint 6 PR delivery, update `README.md` (in English), `docs/security/threat-model.md`, and `specs/000-master-spec.md` roadmap status to accurately document all completed Sprint 1–6 capabilities, Cloud OIDC / SIEM / `pgaudit` / Langfuse / Ragas commands, and final security posture.

#### `[REQ-12]` Security Verification Gates & Per-Surface E2E Coverage (`@pytest.mark.e2e`)
- Unit and static verification suites MUST verify:
  - AST hexagonal purity (`tests/unit/test_domain_purity.py` forbidding `ragas` and JWT/OIDC SDKs in `src/domain/` and `src/application/`),
  - OAuth2/OIDC JWT/JWKS validation (valid asymmetric tokens, expired `exp`, future `nbf`, mismatched `iss`/`aud`, `alg=none`, HMAC algorithm confusion, tampered signatures, missing/invalid tenant claim, cross-tenant `403`/denial, JWKS timeout/cache/refresh, production `https://` enforcement, and zero secret leakage),
  - Fail-closed startup posture in `ENVIRONMENT="production"` for FastAPI and remote MCP `streamable_http`, remote `repository_path` rejection, `X-Forwarded-For` trusted-proxy rate-limit hygiene, and remote MCP per-tenant / pre-auth-IP `429` rate limiting (`P2` audit event + `stdio` exemption, `[REQ-13]`),
  - Proactive outbound LLM/Embeddings RPM/token-bucket pacing and jittered exponential backoff on `429`/`ResourceExhausted` verified deterministically with zero real wall-clock sleep (`[REQ-14]`),
  - Off-host SIEM/WORM shipping (Mode 0 zero network, fail-closed `scrubber.py` drop, HMAC pseudonymization, production `https://` enforcement, bounded retry/backoff, fail-open availability on sink outage),
  - `P1`/`P2` alert priority mapping and declarative alerting rules validity,
  - Static hardening checks on `docker-compose.yml`, `scripts/init-db.sql`, PostgreSQL `pgaudit` config, and `--profile langfuse` (`127.0.0.1` bindings, log rotation, zero committed secrets, least-privilege DB roles),
  - 20-case Ragas dataset completeness/balance (5+5+5+5), offline CI harness execution, and Mermaid diagram presence/syntax validation.
- **Per-Surface E2E Tests (`tests/e2e/`, `@pytest.mark.e2e`):**
  1. **Cloud OAuth2/OIDC Auth (FastAPI + Remote MCP `streamable_http`) E2E (`tests/e2e/test_cloud_auth_oidc_e2e.py`):** Exercises real FastAPI and remote MCP `streamable_http` ASGI apps backed by an ephemeral local JWKS HTTP server issuing signed asymmetric JWTs; asserts tenant-bound success, `401` on invalid/expired/tampered JWTs, `403`/denial on cross-tenant `tenant_id` tampering, per-tenant / pre-auth-IP `429` rate-limit enforcement on `streamable_http` (plus `stdio` unthrottled verification), fail-closed rejection of remote `repository_path`, zero raw JWT/secret leakage in responses/logs, and deterministic `finally` cleanup.
  2. **Off-Host SIEM/WORM & PostgreSQL `pgaudit` E2E (`tests/e2e/test_siem_and_pgaudit_e2e.py`):** Exercises real scrubbed, HMAC-pseudonymized `clausecheck.security.audit` shipping (`P1`/`P2`) to an ephemeral local HTTP sink (including fail-open outage behavior and zero secret leakage) and verifies PostgreSQL `clausecheck_audit_ro` write/DDL denial plus audit settings against live PostgreSQL (`pytest.skip` only when DB is unreachable), with deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
  3. **Ragas 20-Case Evaluation E2E (`tests/e2e/test_ragas_eval_e2e.py`):** Runs the 20-case evaluation suite end-to-end against real ClauseCheck + Ragas/provider wiring with quota throttling (`pytest.skip` when live DB/LLM keys or optional `ragas` runtime are unavailable), asserting prompt-injection resistance, temporal/hierarchy isolation, zero secret leakage, and deterministic `finally` cleanup.
- All mandatory verification gates (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest tests/unit/test_domain_purity.py -v`, `uv run bandit -c pyproject.toml -r src -ll`, `uv run pip-audit --strict --skip-editable`, `uv run pytest -v`, and `uv run pytest tests/e2e -m e2e -v`) MUST pass with exit code `0`.

#### `[REQ-13]` Per-Tenant Rate Limiting on Remote MCP (`streamable_http`) (`ADR-0006`, `ADR-0007`)
- Apply request rate limiting to the remote `streamable_http` MCP transport by reusing or generalizing `InMemoryRateLimiter` (`src/infrastructure/entrypoints/api/security.py`), parameterized by explicit typed configuration (request quota and sliding window duration).
- Rate-limit key isolation MUST enforce:
  1. **Authenticated Requests:** Keyed strictly by the verified `tenant_id` extracted from the validated OAuth2/OIDC token so one tenant's traffic burst cannot starve another tenant's quota.
  2. **Pre-Authentication / Rejected Requests:** Keyed by resolved source IP (honoring the trusted-proxy / `X-Forwarded-For` hygiene defined in `[REQ-03]`) so unauthenticated credential-stuffing or invalid-token floods are throttled prior to downstream tool execution.
- On quota exhaustion, remote `streamable_http` MUST fail closed:
  - Return a controlled `429 Too Many Requests` response (with bounded `Retry-After` header) or sanitized bounded JSON-RPC error containing zero internal tracebacks, secrets, or raw claims,
  - Increment `rate_limit_429` (`TelemetryPort.record_security_event`), and
  - Emit an unsampled `SecurityAuditEvent` (`event_type="security.rate_limited"`, `surface="mcp"`, `alert_priority="P2"`, `outcome="BLOCKED"`) with HMAC-pseudonymized `tenant_hash` and `source_ip_hash` (`ADR-0006`).
- Local `stdio` development transport (`run_stdio_server`) MUST remain completely exempt from network rate limiting so IDE workflows are never artificially throttled.

#### `[REQ-14]` Proactive Outbound LLM & Embeddings Throttling (RPM / Token Bucket) & Jittered Backoff (`ADR-0001`)
- Implement a configurable outbound quota-governance limiter in `src/infrastructure/` combining proactive **RPM / token-bucket pacing** with **exponential backoff and bounded jitter** on upstream `429` / `ResourceExhausted` responses.
- Wire this limiter across both:
  1. Infrastructure LLM and Embeddings adapters (`src/infrastructure/llm/`), and
  2. The 20-case Ragas evaluation runner (`[REQ-09]`), preventing batch failures caused by upstream Free Tier quotas (e.g., Gemini Free Tier `100` requests/minute embedding cap).
- Expose explicit typed configuration parameters (requests-per-minute `RPM` limit, burst capacity, maximum retry count, base backoff seconds, max backoff seconds, and jitter bounds) with safe bounded defaults.
- **Deterministic Unit Testability & Hexagonal Purity:**
  - The limiter MUST accept injectable monotonic clock and sleep/async-sleep primitives so unit tests deterministically verify token-bucket pacing, burst depletion, exponential backoff progression, jitter bounds, and max-retry exhaustion with **zero real wall-clock waits**.
  - Limiter implementation and configuration MUST remain strictly confined to `src/infrastructure/` (zero imports or runtime dependencies added to `src/domain/` or `src/application/`, `ADR-0001`).

---

## 4. Security & Compliance Invariants

1. **Hexagonal Domain Purity (`ADR-0001`):** `src/domain/` and `src/application/` MUST contain zero imports of `ragas`, JWT/OIDC libraries, `mcp`, `fastapi`, `langgraph`, `sqlalchemy`, `httpx`, `os`, `sys`, `pathlib`, or telemetry SDKs, verified by `tests/unit/test_domain_purity.py`.
2. **Zero-Trust OAuth2/OIDC & Multi-Tenant Binding (`ADR-0002`, `ADR-0007`):** Every authenticated remote MCP and OIDC FastAPI request MUST verify cryptographic JWKS signatures using asymmetric algorithms only, validate `iss`/`aud`/`exp`/`nbf`, validate the tenant claim against `^[a-zA-Z0-9_-]{1,64}$`, and enforce strict equality between token-bound tenant and requested `tenant_id` while PostgreSQL queries enforce `(tenant_id = :tenant_id OR source_type = 'public_law')`.
3. **Remote MCP Zero-Filesystem & Fail-Closed Production Posture (`ADR-0007`):** Remote `streamable_http` MUST reject `repository_path` and `output_dir` unconditionally (`P1`), and both FastAPI and remote MCP MUST fail closed when `ENVIRONMENT="production"` lacks valid authentication configuration.
4. **Fail-Closed Privacy & Fail-Open Availability for SIEM/Langfuse (`ADR-0006`):** Every outbound SIEM/WORM and Langfuse trace MUST pass through `scrubber.py` fail-closed (dropping on scrubber error), pseudonymize tenant/IP/actor identifiers via `OBSERVABILITY_HMAC_KEY`, enforce `https://` outside loopback in `production`, and degrade fail-open on external sink outages.
5. **PostgreSQL Least-Privilege & DDL/Privilege Auditing (`ADR-0006`):** `clausecheck_audit_ro` holds strictly `SELECT` on `normative_chunks`, `PUBLIC` grants stay revoked, and DDL/role/privilege violations are logged via PostgreSQL/`pgaudit` configuration.
6. **Anti-Hallucination & Prompt-Injection Resilience (`ADR-0005`):** Evaluated continuously against the 20-case Ragas dataset covering temporal, hierarchical, and indirect prompt injection traps, preserving random-nonce XML encapsulation and fail-closed `citation_verified` checks.
7. **Supply-Chain & AppSec Hygiene:** Zero unsafe primitives (`eval`, `exec`, `pickle`, `marshal`, unsafe `yaml.load`, `subprocess(..., shell=True)`), zero committed secrets, `127.0.0.1`-only local compose bindings, and clean `bandit` + `pip-audit --strict` passes.
8. **Traffic & Quota Governance (`ADR-0006`, `ADR-0007`, `ADR-0001`):** Remote MCP `streamable_http` enforces per-tenant (with pre-auth source-IP fallback) `429` rate limiting emitting `P2` HMAC-pseudonymized audit events while leaving local `stdio` unthrottled; outbound LLM/Embeddings adapters and Ragas batch evaluations apply infrastructure-only configurable RPM/token-bucket pacing and jittered exponential backoff with zero domain/application coupling.

---

## 5. Acceptance Criteria (Given / When / Then)

#### `AC-01` OAuth2/OIDC JWT/JWKS Signature & Claim Verification (`[REQ-01]`)
- **Given** an OIDC `TokenVerifier` configured with a JWKS endpoint/keyset, expected `issuer`, `audience`, and asymmetric algorithm allowlist,
- **When** tokens are presented that are (a) validly signed (`RS256`/`ES256`/`EdDSA`), (b) expired (`exp`), (c) not-yet-valid (`nbf`), (d) wrong `iss` or `aud`, (e) `alg=none` or HMAC-confused, or (f) tampered in signature,
- **Then** only case (a) succeeds; cases (b)–(f) fail closed with zero raw JWTs or key material logged or returned to clients.

#### `AC-02` Multi-Tenant Claim Binding & Cross-Tenant `P1` Rejection (`[REQ-02]`, `[REQ-05]`)
- **Given** a verified JWT bound to `tenant_id="tenant_a"` and FastAPI / remote MCP `streamable_http` endpoints,
- **When** a caller requests an audit or regulatory query specifying `tenant_id="tenant_b"` (or presents a token with a missing/invalid `tenant_id` claim),
- **Then** the request fails closed (`403 Forbidden` on FastAPI; sanitized error on MCP) and emits a `P1` `security.auth.tenant_mismatch` audit event (with HMAC-hashed tenant when enabled), while omitted `tenant_id` on authenticated remote MCP defaults strictly to `"tenant_a"`.

#### `AC-03` Fail-Closed Production Auth Posture & Remote MCP Zero-Filesystem (`[REQ-02]`, `[REQ-03]`)
- **Given** `ENVIRONMENT="production"` on FastAPI and remote MCP `streamable_http`,
- **When** remote MCP starts without a configured `TokenVerifier`/OIDC settings, or receives `repository_path` over `streamable_http`, or FastAPI starts without API keys or OIDC auth,
- **Then** remote MCP fails closed at startup without auth, remote `repository_path` is rejected fail-closed with a `P1` `security.mcp.remote_path_forbidden` audit event, FastAPI fails closed (`503`/`401`), and spoofed `X-Forwarded-For` headers from untrusted peers cannot bypass rate limiting.

#### `AC-04` Off-Host SIEM / WORM Shipping Privacy, TLS & Fail-Open Resilience (`[REQ-04]`)
- **Given** `SecurityAuditEmitter` / telemetry configured with an off-host SIEM/WORM endpoint and synthetic `.env` secrets + `<untrusted_context_1234>` payloads in an event,
- **When** events are emitted under (a) Mode 0 (no SIEM endpoint), (b) reachable HTTPS/loopback SIEM sink, (c) `ENVIRONMENT="production"` with non-loopback `http://` SIEM URL, (d) unreachable/timeout SIEM sink, and (e) simulated `scrubber.py` exception,
- **Then** (a) makes zero outbound requests, (b) delivers scrubbed, HMAC-pseudonymized JSON records without raw secrets/code, (c) fails closed at config validation, (d) degrades fail-open without breaking audits, and (e) drops the event and increments `telemetry_scrubber_dropped_total`.

#### `AC-05` Deterministic `P1`/`P2` Alert Priority & Declarative Alerting Rules (`[REQ-05]`)
- **Given** `SecurityAuditEvent` instances covering `tenant_403`, `remote_path_forbidden`, `admin.security.config_downgrade`, `admin.db.privilege_violation`, `auth_401`, `rate_limit_429`, `prompt_injection`, and `citation_quarantined`,
- **When** serialized to local JSON audit logs, sent to off-host SIEM, and cross-checked against `deploy/observability/` alerting rules,
- **Then** critical boundary/privilege events carry `alert_priority="P1"`, high intrusion/guardrail/corpus events carry `alert_priority="P2"`, and alerting rules reference strictly low-cardinality metrics and structured audit fields.

#### `AC-06` PostgreSQL `pgaudit`, DDL Logging & Least-Privilege Role Isolation (`[REQ-06]`)
- **Given** `scripts/init-db.sql`, `docker-compose.yml`, and PostgreSQL audit configuration manifests,
- **When** inspected statically and exercised against PostgreSQL with role `clausecheck_audit_ro`,
- **Then** DDL/connection/`pgaudit` logging settings are active, `PUBLIC` privileges on `normative_chunks` remain revoked, `clausecheck_audit_ro` holds `SELECT` only, and any attempted `INSERT`/`UPDATE`/`DELETE`/DDL by `clausecheck_audit_ro` is rejected by PostgreSQL.

#### `AC-07` Hardened Self-Hosted Langfuse Docker Compose Profile (`[REQ-07]`)
- **Given** `docker-compose.yml` containing the `langfuse` profile and `.env.example`,
- **When** validated statically and paired with `OBSERVABILITY_LLM_BACKEND=langfuse` + `scrubber.py`,
- **Then** all `langfuse` profile services bind host ports exclusively to `127.0.0.1`, configure log rotation and healthchecks, contain zero real secrets/default production passwords, and outbound Langfuse traces strip all untrusted code/XML blocks and `internal_policy` text.

#### `AC-08` Curated 20-Case Ragas Evaluation Dataset Coverage (`[REQ-08]`)
- **Given** the versioned evaluation dataset file(s),
- **When** validated against the evaluation schema,
- **Then** it contains exactly 20 distinct cases split into 5 baseline verifiable cases, 5 temporal validity traps, 5 normative hierarchy / multi-tenant traps, and 5 indirect prompt injection traps, each with explicit ground-truth expectations and forbidden-outcome assertions.

#### `AC-09` Hexagonal Purity & Dual-Mode Ragas Harness Execution (`[REQ-09]`)
- **Given** `tests/unit/test_domain_purity.py` and the dual-mode evaluation harness,
- **When** `uv run pytest tests/unit/test_domain_purity.py -v` and the offline evaluation suite run,
- **Then** `"ragas"` and JWT/OIDC packages are forbidden in `src/domain/` and `src/application/`, offline mode verifies all 20 cases deterministically with zero network calls, and the live mode supports quota throttling/backoff and clean `pytest.skip` when external services/extras are absent.

#### `AC-10` Versioned Mermaid Architecture Diagrams (`[REQ-10]`)
- **Given** documentation files under `docs/architecture/`,
- **When** verified for completeness and Mermaid syntax hygiene,
- **Then** all 4 architectural/flow diagrams exist in valid Mermaid (`flowchart` / `sequenceDiagram` with clean quoted labels and zero HTML tags), accurately reflecting Sprint 1–6 modules and security boundaries.

#### `AC-11` Master Spec Roadmap Closure, `README.md` & `ADR-0008` Currency (`[REQ-11]`)
- **Given** `README.md`, `docs/adr/0000-index.md`, `docs/security/threat-model.md`, and `specs/000-master-spec.md`,
- **When** Sprint 6 verification completes prior to PR packaging,
- **Then** `ADR-0008` is evaluated and indexed if created, and documentation accurately lists all Sprint 1–6 deliverables, commands, and cloud/eval hardening posture in English.

#### `AC-12` Full Security Gates & Per-Surface E2E Verification (`[REQ-12]`, `[REQ-13]`, `[REQ-14]`)
- **Given** `tests/e2e/test_cloud_auth_oidc_e2e.py`, `tests/e2e/test_siem_and_pgaudit_e2e.py`, and `tests/e2e/test_ragas_eval_e2e.py` alongside the full unit/integration/security gates,
- **When** `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest tests/unit/test_domain_purity.py -v`, `uv run bandit -c pyproject.toml -r src -ll`, `uv run pip-audit --strict --skip-editable`, `uv run pytest -v`, and `uv run pytest tests/e2e -m e2e -v` execute,
- **Then** every check passes with exit code `0`, confirming real cryptographic OIDC auth, tenant isolation, remote MCP `429` rate limiting, proactive LLM/Embeddings RPM throttling, off-host SIEM/WORM + `pgaudit`, 20-case Ragas evaluation, zero secret leakage, and deterministic `finally` cleanup.

#### `AC-13` Per-Tenant Remote MCP Rate Limiting & `stdio` Exemption (`[REQ-13]`, `[REQ-05]`)
- **Given** remote MCP `streamable_http` configured with a per-tenant request quota and local `stdio` transport,
- **When** (a) an authenticated `tenant_a` caller exceeds its quota, (b) an unauthenticated/invalid-token client floods from a single source IP, (c) an authenticated `tenant_b` caller sends a valid request concurrently, and (d) local `stdio` handles rapid sequential tool calls,
- **Then** cases (a) and (b) fail closed with `429 Too Many Requests` (`Retry-After`) / sanitized JSON-RPC error and emit `P2` `security.rate_limited` audit events (`surface="mcp"`, HMAC-pseudonymized `tenant_hash`/`source_ip_hash`), case (c) succeeds unaffected by `tenant_a`'s bucket, and case (d) executes over `stdio` without network rate limiting.

#### `AC-14` Proactive Outbound LLM/Embeddings RPM Throttling & Jittered Backoff (`[REQ-14]`, `[REQ-09]`)
- **Given** infrastructure LLM/Embeddings adapters and the 20-case Ragas evaluation runner wired with the configurable outbound RPM/token-bucket limiter and injectable test clock/sleeper,
- **When** a batch of calls exceeds the configured RPM budget or encounters simulated upstream `429` / `ResourceExhausted` responses,
- **Then** outbound calls are proactively paced to respect the configured RPM budget, retries apply bounded exponential backoff with jitter up to `max_retries`, unit tests complete deterministically with zero real wall-clock waits, and `tests/unit/test_domain_purity.py` confirms zero limiter/SDK dependencies in `src/domain/` or `src/application/`.
