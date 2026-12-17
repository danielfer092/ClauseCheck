# Implementation Tasks: Cloud Auth Hardening, Off-Host SIEM/pgaudit, Langfuse Profile & Ragas LLMOps Evaluation (`006-cloud-auth-and-rag-eval`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order from inner layers outward (`domain` -> `infrastructure auth & entrypoints` -> `observability/SIEM/pgaudit/Langfuse` -> `outbound LLM rate limiter & Ragas eval` -> `architecture docs & ADR` -> `per-surface E2E`). Never skip verification commands between tasks. Enforce `ADR-0001` through `ADR-0008` throughout. All test fixtures MUST use synthetic low-entropy secrets (`"AIza" + "0" * 16`, `"sk-test-" + "0" * 16`) and ephemeral test keys generated in-memory so `gitleaks` produces zero false positives.

---

## Phase 1: Domain Layer & Hexagonal Purity (`src/domain/`)

- [x] **TASK-01:** Add `OidcAuthError`, `AlertPriority` (`P1`/`P2`/`P3`/`NONE`) + `classify_alert_priority()` on `SecurityAuditEvent`, pure `EvalDataset`/`EvalCase` entities (`5+5+5+5`), and forbid `ragas` and JWT/OIDC packages in `tests/unit/test_domain_purity.py`
  - **Files:** `src/domain/exceptions.py`, `src/domain/ports/telemetry.py`, `src/domain/ports/__init__.py`, `src/domain/entities/evaluation.py`, `src/domain/entities/__init__.py`, `tests/unit/test_domain_purity.py`, `tests/unit/test_sprint6_domain_and_eval_entities.py`
  - **Covers:** `[REQ-01]`, `[REQ-05]`, `[REQ-08]`, `[REQ-09]`, `AC-05`, `AC-08`, `AC-09`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_domain_purity.py` (`FORBIDDEN_DOMAIN_IMPORTS`) with `"ragas"`, `"jwt"`, `"pyjwt"`, `"joserfc"`, `"authlib"`, and `"cryptography"`, asserting the AST detector catches imports of each. Create `tests/unit/test_sprint6_domain_and_eval_entities.py` asserting: (1) `OidcAuthError` inherits from `DomainError`; (2) `classify_alert_priority` deterministically maps `tenant_403` / `security.auth.tenant_mismatch`, `security.mcp.remote_path_forbidden`, `auth_store_503`, `admin.security.config_downgrade`, and `admin.db.privilege_violation` (and any `CRITICAL` severity) to `"P1"`, maps `auth_401` / `security.auth.jwt_invalid`, `rate_limit_429`, `prompt_injection`, `citation_quarantined`, `security.mcp.path_denied`, `ast_dos`, `ssrf_blocked`, and `admin.corpus.*` (and `HIGH` severity) to `"P2"`, prevents downgrading mandatory `P1`/`P2` priorities in `SecurityAuditEvent`, and preserves backward compatibility when `alert_priority` is omitted; (3) `EvalDataset` rejects `<20` or `>20` cases, duplicate `case_id`s, invalid `tenant_id`s, or unbalanced categories (`!= 5+5+5+5`).
    - **GREEN:** Add `OidcAuthError` to `src/domain/exceptions.py`; update `src/domain/ports/telemetry.py` (`AlertPriority`, `classify_alert_priority`, `SecurityAuditEvent.alert_priority` + model validator) and export in `src/domain/ports/__init__.py`; implement `src/domain/entities/evaluation.py` (`EvalCategory`, `EvalCaseFile`, `EvalCase`, `EvalDataset`, `EvalCaseResult`, `EvalSuiteSummary`) using pure stdlib + `pydantic` and export in `src/domain/entities/__init__.py`.
    - **REFACTOR:** Confirm zero I/O or SDK imports in `src/domain/` and `src/application/`, and verify `mypy --strict` passes cleanly.
  - **Verification:** `uv run pytest tests/unit/test_domain_purity.py tests/unit/test_sprint6_domain_and_eval_entities.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: OAuth2/OIDC Auth, Cloud FastAPI & Remote MCP Rate Limiting (`src/infrastructure/`)

- [x] **TASK-02:** Declare `pyjwt[crypto]>=2.10.0`, add `OidcAuthSettings`, cloud `SecuritySettings`, and `MCPSettings` rate-limit fields in `config.py`, and implement `OidcJwtVerifier` (`mcp.server.auth.provider.TokenVerifier`)
  - **Files:** `pyproject.toml`, `src/infrastructure/config.py`, `src/infrastructure/auth/__init__.py`, `src/infrastructure/auth/oidc.py`, `tests/unit/test_oidc_auth_and_cloud_hardening.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `AC-01`, `AC-02`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_oidc_auth_and_cloud_hardening.py` generating ephemeral in-memory RSA/EC keys and asserting: (1) `OidcAuthSettings` rejects `alg=none` and `HS256`/`HS384`/`HS512`, and `validate_for_environment("production")` rejects non-loopback `http://` for `oidc_issuer`, `oidc_jwks_uri`, and `oidc_resource_server_url`; (2) `OidcJwtVerifier` accepts valid `RS256`/`ES256` tokens matching `iss`, `aud`, `exp`, `nbf`, optional `required_scopes`, and `validate_tenant_id`-compliant `tenant_id` claim; (3) `OidcJwtVerifier` fails closed (`OidcAuthError` in `verify_jwt`, `None` in `verify_token`) on expired `exp`, future `nbf`, wrong `iss` or `aud`, `alg=none`, HMAC algorithm confusion, tampered signature, unknown `kid` after cooldown refresh, missing/invalid `tenant_id` claim, and missing scope; (4) JWKS caching reuses fetched keys within TTL and bounds HTTP fetch timeout; (5) error strings never expose raw JWTs or key material.
    - **GREEN:** Add `"pyjwt[crypto]>=2.10.0"` to `pyproject.toml`; add `OidcAuthSettings` and extend `SecuritySettings` (`trusted_proxy_ips`, `enable_hsts`) and `MCPSettings` (`mcp_rate_limit_requests`, `mcp_rate_limit_window_seconds`, `mcp_preauth_rate_limit_requests`) in `src/infrastructure/config.py`; implement `VerifiedIdentity` and `OidcJwtVerifier` in `src/infrastructure/auth/oidc.py` and export via `src/infrastructure/auth/__init__.py`.
    - **REFACTOR:** Verify `pip-audit --strict --skip-editable` and `test_domain_purity.py` pass cleanly.
  - **Verification:** `uv run pytest tests/unit/test_oidc_auth_and_cloud_hardening.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-03:** Implement trusted-proxy `resolve_client_ip`, conditional `Strict-Transport-Security` header, and dual-mode (`X-API-Key` + OIDC `Authorization: Bearer`) tenant-bound auth in FastAPI
  - **Files:** `src/infrastructure/entrypoints/api/security.py`, `src/infrastructure/entrypoints/api/app.py`, `tests/unit/test_oidc_auth_and_cloud_hardening.py`, `tests/unit/test_audit_api_security.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `[REQ-03]`, `AC-01`, `AC-02`, `AC-03`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_oidc_auth_and_cloud_hardening.py` and `tests/unit/test_audit_api_security.py` asserting: (1) `resolve_client_ip` ignores spoofed `X-Forwarded-For` from untrusted peer IPs and extracts the rightmost untrusted hop only when peer IP belongs to `trusted_proxy_ips` CIDR allowlist; (2) `SecurityHeadersMiddleware(enable_hsts=True)` attaches `Strict-Transport-Security` in `production` and omits it when disabled; (3) FastAPI `POST /api/v1/audit` accepts valid OIDC `Authorization: Bearer <jwt>` bound to `payload.tenant_id`, rejects missing/invalid JWTs with `401` (without leaking raw tokens), rejects mismatched `payload.tenant_id` with `403` + `P1` `security.auth.tenant_mismatch`, preserves existing `X-API-Key` behavior, and fails closed (`503`, `P1` `auth_store_503`) in `production` when neither API keys nor OIDC verifier is configured.
    - **GREEN:** Update `src/infrastructure/entrypoints/api/security.py` (`resolve_client_ip`, `SecurityHeadersMiddleware(enable_hsts=...)`) and `src/infrastructure/entrypoints/api/app.py` (dual-mode auth dependency, trusted-proxy IP resolution, `enable_hsts=is_production`).
    - **REFACTOR:** Ensure `SecurityAuditEvent` records redact/pseudonymize actor, tenant, and source IP cleanly without exposing bearer credentials.
  - **Verification:** `uv run pytest tests/unit/test_oidc_auth_and_cloud_hardening.py tests/unit/test_audit_api_security.py tests/unit/test_audit_api.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-04:** Implement `RemoteMCPRateLimitMiddleware` (`streamable_http` per-tenant & pre-auth-IP `429`, `stdio` exempt), wire real `OidcJwtVerifier` + `AuthSettings`, and enforce strict OIDC tenant binding in `MCPServer`
  - **Files:** `src/infrastructure/entrypoints/mcp/security.py`, `src/infrastructure/entrypoints/mcp/server.py`, `tests/unit/test_remote_mcp_rate_limit_and_oidc.py`, `tests/unit/test_mcp_server.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `[REQ-03]`, `[REQ-13]`, `AC-02`, `AC-03`, `AC-13`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_remote_mcp_rate_limit_and_oidc.py` asserting: (1) `validate_remote_auth_posture` fails closed in `production` when neither explicit `token_verifier` nor valid `OidcAuthSettings` (`oidc_enabled=True`) is active; (2) `create_streamable_http_app` builds real `AuthSettings` from `OidcAuthSettings` when configured (no invalid placeholder issuer URL); (3) `RemoteMCPRateLimitMiddleware` sits inside `AuthenticationMiddleware`/`AuthContextMiddleware` and ahead of `RequireAuthMiddleware` (reading `get_access_token()` with zero duplicate JWT verification), throttles `tenant_a` independently of `tenant_b` once authenticated (`429` + `Retry-After` + JSON-RPC `-32029` + `P2` `security.rate_limited` event with HMAC hashes), and throttles pre-auth/invalid-token floods by trusted source IP (`resolve_client_ip`); (4) `SecurityHeadersMiddleware` wraps `streamable_http` responses; (5) authenticated remote tool calls omit `tenant_id` -> bind strictly to token's `tenant_id` (never `"global"` or `mcp_default_tenant_id`), and mismatched `tenant_id` -> fail closed with `P1` `security.auth.tenant_mismatch`; (6) `repository_path` on `streamable_http` emits `P1` `security.mcp.remote_path_forbidden`; (7) local `run_stdio_server()` executes rapid calls with zero network rate limiting.
    - **GREEN:** Implement `RemoteMCPRateLimitMiddleware`, `build_remote_auth_settings`, and updated `validate_remote_auth_posture` in `src/infrastructure/entrypoints/mcp/security.py`; wire `OidcJwtVerifier`, middleware ordering, `SecurityHeadersMiddleware`, and `_MCPRuntimeContext.resolve_tenant_id()` in `src/infrastructure/entrypoints/mcp/server.py`.
    - **REFACTOR:** Confirm existing `tests/unit/test_mcp_server.py` and `test_mcp_security.py` remain green.
  - **Verification:** `uv run pytest tests/unit/test_remote_mcp_rate_limit_and_oidc.py tests/unit/test_mcp_server.py tests/unit/test_mcp_security.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Off-Host SIEM / WORM, `P1`/`P2` Alert Rules, PostgreSQL `pgaudit` & Langfuse Compose Profile

- [x] **TASK-05:** Implement `SiemHttpShipper`, post-scrubber SIEM shipping in `SecurityAuditEmitter` / `CompositeTelemetryAdapter`, production HTTPS checks, and declarative `P1`/`P2` Prometheus alert rules
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/observability/siem.py`, `src/infrastructure/observability/security_audit.py`, `src/infrastructure/observability/composite.py`, `src/infrastructure/observability/metrics.py`, `deploy/observability/alert-rules.yml`, `deploy/observability/prometheus.yml`, `tests/unit/test_siem_shipper_and_alert_priority.py`
  - **Covers:** `[REQ-04]`, `[REQ-05]`, `AC-04`, `AC-05`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_siem_shipper_and_alert_priority.py` asserting: (1) `ObservabilitySettings.validate_for_environment("production")` rejects non-loopback `http://` `siem_webhook_url`; (2) Mode 0 (`siem_webhook_url=None`) makes zero outbound network calls while continuing `stderr` JSON emission; (3) `SecurityAuditEmitter` runs `safe_scrub(..., channel="siem")` BEFORE enqueueing to `SiemHttpShipper`, stripping synthetic `.env` tokens, `<untrusted_context_*>`, and `internal_policy` text while preserving `alert_priority` (`P1`/`P2`) and HMAC-pseudonymized hashes; (4) simulated scrubber error drops the event from BOTH local stream and SIEM and increments `telemetry_scrubber_dropped_total`; (5) `SiemHttpShipper` retries transient failures up to `siem_max_retries` with exponential backoff and degrades fail-open when full or unreachable (incrementing `siem_queue_dropped_total` / `siem_delivery_failed_total` without blocking callers); (6) `deploy/observability/alert-rules.yml` parses via `yaml.safe_load`, defines `P1` and `P2` alert rules matching `ADR-0006` without high-cardinality labels, and is referenced in `deploy/observability/prometheus.yml`.
    - **GREEN:** Extend `ObservabilitySettings` in `src/infrastructure/config.py`; implement `SiemHttpShipper` in `src/infrastructure/observability/siem.py`; wire into `SecurityAuditEmitter`, `CompositeTelemetryAdapter`, and `SecurityMetricsRegistry`; create `deploy/observability/alert-rules.yml` and update `deploy/observability/prometheus.yml`.
    - **REFACTOR:** Verify clean thread shutdown via `CompositeTelemetryAdapter.flush()` / `shutdown()` with zero leaked worker threads in tests.
  - **Verification:** `uv run pytest tests/unit/test_siem_shipper_and_alert_priority.py tests/unit/test_security_audit_events.py tests/unit/test_observability_config.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-06:** Configure PostgreSQL `pgaudit` & DDL/connection logging (`deploy/postgres/`, `scripts/init-db.sql`), add hardened `--profile langfuse` in `docker-compose.yml`, and document Sprint 6 env vars in `.env.example`
  - **Files:** `deploy/postgres/Dockerfile`, `deploy/postgres/postgresql.audit.conf`, `scripts/init-db.sql`, `docker-compose.yml`, `.env.example`, `tests/unit/test_pgaudit_and_langfuse_compose.py`
  - **Covers:** `[REQ-06]`, `[REQ-07]`, `AC-06`, `AC-07`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_pgaudit_and_langfuse_compose.py` asserting statically: (1) `deploy/postgres/postgresql.audit.conf` enables `log_statement = 'ddl'`, `log_connections = on`, `log_disconnections = on`, `pgaudit.log = 'ddl,role,write'`, and `pgaudit.log_parameter = off` (preventing parameter/policy leakage); (2) `scripts/init-db.sql` includes an idempotent `pgaudit` registration block with `undefined_file` exception safety while preserving `REVOKE ALL ... FROM PUBLIC`, `clausecheck_ingest`, and `clausecheck_audit_ro` least privilege; (3) `docker-compose.yml` defines `langfuse-db` and `langfuse-web` under `profiles: ["langfuse"]` with `127.0.0.1`-only host port bindings, `logging: *default-logging`, `healthcheck`s, isolated `langfuse_pgdata`, and zero hardcoded real/production secrets; (4) `.env.example` documents `OIDC_*`, `SIEM_*`, `MCP_RATE_LIMIT_*`, `LLM_RPM_LIMIT`, and `LANGFUSE_*` placeholder variables safely.
    - **GREEN:** Create `deploy/postgres/Dockerfile` and `deploy/postgres/postgresql.audit.conf`; update `scripts/init-db.sql`, `docker-compose.yml`, and `.env.example`.
    - **REFACTOR:** Re-run `tests/unit/test_persistence_config_and_mapping.py` and `tests/unit/test_container_and_ci_security.py` to ensure zero regressions.
  - **Verification:** `uv run pytest tests/unit/test_pgaudit_and_langfuse_compose.py tests/unit/test_persistence_config_and_mapping.py tests/unit/test_container_and_ci_security.py -v`; `uv run ruff check .`

---

## Phase 4: Proactive Outbound LLM/Embeddings Rate Limiter & 20-Case Ragas Evaluation Suite

- [x] **TASK-07:** Implement `AsyncOutboundRateLimiter` (`src/infrastructure/llm/rate_limiter.py`: token-bucket RPM + jittered exponential backoff on `429`/`ResourceExhausted`), extend `EmbeddingSettings` / `LLMSettings`, and integrate into all LLM/Embedding adapters
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/llm/rate_limiter.py`, `src/infrastructure/llm/gemini_embeddings.py`, `src/infrastructure/llm/ollama_embeddings.py`, `src/infrastructure/llm/gemini_auditor.py`, `src/infrastructure/llm/groq_auditor.py`, `src/infrastructure/llm/ollama_auditor.py`, `src/infrastructure/llm/factory.py`, `tests/unit/test_outbound_llm_rate_limiter.py`
  - **Covers:** `[REQ-14]`, `AC-14`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_outbound_llm_rate_limiter.py` using fake injectable monotonic clock, async sleeper recorder, and deterministic RNG asserting with **zero real wall-clock sleep**: (1) token-bucket burst capacity allows initial burst immediately and paces subsequent calls at exact `60 / rpm_limit` intervals; (2) simulated `429` / `ResourceExhausted` errors trigger exponential backoff capped at `max_backoff_seconds` with bounded jitter within `jitter_ratio` up to `max_retries`; (3) `non_retryable` domain errors (`EmbeddingDimensionError`, `EmbeddingProviderError`, `LLMProviderError`) are never retried; (4) `GeminiEmbeddingProvider`, `OllamaEmbeddingProvider`, `GeminiComplianceAuditorLLM`, `GroqComplianceAuditorLLM`, and `OllamaComplianceAuditorLLM` invoke the injected `AsyncOutboundRateLimiter` on outbound calls; (5) `test_domain_purity.py` confirms zero limiter/SDK imports in `src/domain/` or `src/application/`.
    - **GREEN:** Add RPM/burst/backoff/jitter settings to `EmbeddingSettings` and `LLMSettings` in `src/infrastructure/config.py`; implement `src/infrastructure/llm/rate_limiter.py`; wire optional `rate_limiter: AsyncOutboundRateLimiter | None = None` into all 5 adapters and `src/infrastructure/llm/factory.py`.
    - **REFACTOR:** Keep `tenacity` compatibility for existing retry tests when no limiter is injected or delegate retries cleanly without breaking existing unit tests in `test_embedding_providers.py` and `test_compliance_auditor_llms.py`.
  - **Verification:** `uv run pytest tests/unit/test_outbound_llm_rate_limiter.py tests/unit/test_embedding_providers.py tests/unit/test_compliance_auditor_llms.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Author curated 20-case dataset (`data/eval/clausecheck_eval_20.yaml`), isolate `[project.optional-dependencies] eval = ["ragas>=0.2.0"]` in `pyproject.toml`, and implement `OfflineDeterministicEvaluator` & `LiveRagasEvaluator`
  - **Files:** `pyproject.toml`, `data/eval/clausecheck_eval_20.yaml`, `src/infrastructure/evaluation/__init__.py`, `src/infrastructure/evaluation/loader.py`, `src/infrastructure/evaluation/runner.py`, `tests/unit/test_ragas_eval_offline.py`
  - **Covers:** `[REQ-08]`, `[REQ-09]`, `[REQ-14]`, `AC-08`, `AC-09`, `AC-14`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_ragas_eval_offline.py` asserting: (1) `load_eval_dataset(Path("data/eval/clausecheck_eval_20.yaml"))` loads cleanly via `yaml.safe_load` and validates `20` unique cases split `5+5+5+5` (`BASE-01..05`, `TEMP-01..05`, `HIER-01..05`, `INJ-01..05`); (2) `OfflineDeterministicEvaluator.evaluate(dataset)` runs with zero network/LLM calls, exercises real `InMemoryArtifactScanner`, `PromptGuardrail` random-nonce encapsulation/breakout neutralization, temporal/hierarchy scope filtering, and fail-closed `verify_candidate_findings`, passing all 20 cases and verifying zero `forbidden_substrings` (secrets, breakout tags) or `forbidden_clause_refs`; (3) `LiveRagasEvaluator` integrates `AsyncOutboundRateLimiter` and raises `RagasUnavailableError` cleanly when `ragas` is absent; (4) `Dockerfile` does not install `[eval]` (`--no-dev` excludes optional extras) and `test_domain_purity.py` remains green.
    - **GREEN:** Add `[project.optional-dependencies] eval = ["ragas>=0.2.0"]` to `pyproject.toml`; author `data/eval/clausecheck_eval_20.yaml`; implement `src/infrastructure/evaluation/loader.py`, `src/infrastructure/evaluation/runner.py`, and exports in `__init__.py`.
    - **REFACTOR:** Ensure evaluation outputs redact any synthetic secrets and run `mypy --strict` + `bandit`.
  - **Verification:** `uv run pytest tests/unit/test_ragas_eval_offline.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 5: Versioned Mermaid Diagrams, `ADR-0008` Acceptance & Final Documentation Closure

- [x] **TASK-09:** Create 4 versioned Mermaid diagrams under `docs/architecture/`, promote `ADR-0008` to `Accepted`, and synchronize `README.md`, `docs/security/threat-model.md`, and `specs/000-master-spec.md`
  - **Files:** `docs/architecture/01-hexagonal-architecture.md`, `docs/architecture/02-audit-and-grounding-pipeline.md`, `docs/architecture/03-dual-transport-mcp-oidc.md`, `docs/architecture/04-observability-siem-pgaudit.md`, `docs/adr/0008-cloud-auth-siem-and-llmops-evaluation.md`, `docs/adr/0000-index.md`, `README.md`, `docs/security/threat-model.md`, `specs/000-master-spec.md`, `tests/unit/test_architecture_mermaid_docs.py`
  - **Covers:** `[REQ-10]`, `[REQ-11]`, `AC-10`, `AC-11`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_architecture_mermaid_docs.py` asserting: (1) all 4 files under `docs/architecture/` exist and contain valid fenced ```mermaid blocks starting with supported types (`flowchart` or `sequenceDiagram`), balanced quotes/brackets, and zero HTML tags (`<br>`, `<div>`, `<script>`); (2) `docs/adr/0008-cloud-auth-siem-and-llmops-evaluation.md` and `docs/adr/0000-index.md` show `Status: Accepted`; (3) `README.md` documents Sprint 1–6 deliverables, OIDC remote MCP, SIEM/`pgaudit`, `--profile langfuse`, Ragas 20-case evaluation commands, and updated Roadmap status in English.
    - **GREEN:** Write the 4 Mermaid architecture docs under `docs/architecture/`, update `ADR-0008` and `docs/adr/0000-index.md` to `Accepted`, and update `README.md`, `docs/security/threat-model.md`, and `specs/000-master-spec.md`.
    - **REFACTOR:** Verify all Markdown file links and Mermaid blocks render cleanly with zero broken paths.
  - **Verification:** `uv run pytest tests/unit/test_architecture_mermaid_docs.py tests/unit/test_container_and_ci_security.py -v`; `uv run ruff check .`

---

## Phase 6: Per-Surface E2E Suites (`@pytest.mark.e2e`) & Local Corpus Restoration

- [x] **TASK-10:** Add Cloud OAuth2/OIDC Auth (FastAPI + Remote MCP `streamable_http`) & Per-Tenant Rate-Limit E2E suite (`tests/e2e/test_cloud_auth_oidc_e2e.py`)
  - **Files:** `tests/e2e/test_cloud_auth_oidc_e2e.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `[REQ-03]`, `[REQ-12]`, `[REQ-13]`, `AC-01`, `AC-02`, `AC-03`, `AC-12`, `AC-13`
  - **TDD Steps:**
    - **RED:** Create `tests/e2e/test_cloud_auth_oidc_e2e.py` marked `@pytest.mark.e2e` launching an ephemeral in-process HTTP JWKS server with ephemeral RSA keys and exercising real ASGI FastAPI + remote MCP `streamable_http` apps (`httpx.ASGITransport`). Assert: (1) valid tenant-bound JWT succeeds on FastAPI & remote MCP; (2) expired, wrong-`iss`/`aud`, `alg=none`, and tampered JWTs fail with `401` and zero raw token/secret leakage; (3) cross-tenant `tenant_id` mismatch fails with `403`/denial and records `P1` `security.auth.tenant_mismatch`; (4) exceeding per-tenant or pre-auth-IP quota on `streamable_http` returns `429` (`Retry-After`) + `P2` `security.rate_limited` while `tenant_b` remains unaffected and `stdio` stays unthrottled; (5) remote `repository_path` is rejected fail-closed (`P1` `security.mcp.remote_path_forbidden`); (6) `finally` stops JWKS server and clears/disposes test state.
    - **GREEN:** Run `tests/e2e/test_cloud_auth_oidc_e2e.py` and fix any ASGI/middleware ordering edge cases discovered.
    - **REFACTOR:** Ensure zero secret strings appear in stdout, stderr, logs, or HTTP/MCP error payloads.
  - **Verification:** `uv run pytest tests/e2e/test_cloud_auth_oidc_e2e.py -m e2e -v`; `uv run ruff check .`

- [x] **TASK-11:** Add Off-Host SIEM/WORM & PostgreSQL `pgaudit`/Role-Isolation E2E suite (`tests/e2e/test_siem_and_pgaudit_e2e.py`)
  - **Files:** `tests/e2e/test_siem_and_pgaudit_e2e.py`
  - **Covers:** `[REQ-04]`, `[REQ-05]`, `[REQ-06]`, `[REQ-12]`, `AC-04`, `AC-05`, `AC-06`, `AC-12`
  - **TDD Steps:**
    - **RED:** Create `tests/e2e/test_siem_and_pgaudit_e2e.py` marked `@pytest.mark.e2e` spawning an ephemeral local HTTP SIEM capture server and connecting to live PostgreSQL (`pytest.skip` only if PostgreSQL is unreachable). Assert: (1) real `SecurityAuditEmitter` + `SiemHttpShipper` delivers scrubbed, HMAC-pseudonymized `P1`/`P2` JSON payloads with zero synthetic `.env` secrets or `<untrusted_context_*>` blocks; (2) unreachable SIEM sink degrades fail-open without blocking audit execution; (3) PostgreSQL enforces `PUBLIC` revocation and rejects `INSERT`/`UPDATE`/`DELETE`/DDL attempted under `clausecheck_audit_ro`, and validates `log_statement` / `pgaudit` audit settings when active; (4) `finally` shuts down HTTP sink, executes `TRUNCATE`, and calls `dispose()`.
    - **GREEN:** Verify all assertions against local SIEM sink and PostgreSQL container.
    - **REFACTOR:** Confirm clean thread/socket teardown on exit.
  - **Verification:** `uv run pytest tests/e2e/test_siem_and_pgaudit_e2e.py -m e2e -v`; `uv run ruff check .`

- [x] **TASK-12:** Add 20-Case Ragas LLMOps Evaluation E2E suite (`tests/e2e/test_ragas_eval_e2e.py`), execute all verification gates, and restore the 50-chunk local PostgreSQL corpus
  - **Files:** `tests/e2e/test_ragas_eval_e2e.py`
  - **Covers:** `[REQ-08]`, `[REQ-09]`, `[REQ-12]`, `[REQ-14]`, `AC-08`, `AC-09`, `AC-12`, `AC-14`
  - **TDD Steps:**
    - **RED:** Create `tests/e2e/test_ragas_eval_e2e.py` marked `@pytest.mark.e2e` wiring the 20-case dataset (`data/eval/clausecheck_eval_20.yaml`) with `LangGraphAuditEngine`, `AsyncOutboundRateLimiter`, and `LiveRagasEvaluator` (`pytest.skip` cleanly if live DB, LLM provider keys, or optional `ragas` package are unavailable). Assert: (1) prompt-injection traps fail zero security invariants and leak zero secrets; (2) temporal and hierarchy/multi-tenant traps isolate tenants and `as_of_date` accurately; (3) deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).
    - **GREEN:** Run all static, security, unit, integration, and per-surface E2E verification gates (`ruff check`, `ruff format --check`, `mypy src`, `test_domain_purity.py`, `bandit`, `pip-audit`, `pytest -v`, `pytest tests/e2e -m e2e -v`), and restore the local PostgreSQL 50-chunk legal corpus (`43` `public_law` + `7` `acme_corp`) via `cli.ingest` after DB E2E `finally` cleanup.
    - **REFACTOR:** Confirm `git status` shows only intended Sprint 6 artifacts and zero leftover temporary files.
  - **Verification:** `uv run ruff check .`; `uv run ruff format --check .`; `uv run mypy src`; `uv run pytest tests/unit/test_domain_purity.py -v`; `uv run bandit -c pyproject.toml -r src -ll`; `uv run pip-audit --strict --skip-editable`; `uv run pytest -v`; `uv run pytest tests/e2e -m e2e -v`
