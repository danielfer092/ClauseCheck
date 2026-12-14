# Feature Specification: Privacy-Preserving Observability, Security Audit Trail & Intrusion Alerting (`004-privacy-preserving-observability`)

## 1. Context & Goal

### Problem Statement
Sprints 1–3 established ClauseCheck's pure hexagonal core, bi-temporal PostgreSQL/`pgvector` hybrid RRF retrieval, deterministic `€0` AST/manifest pre-filter, stateful LangGraph compliance audit engine, `ADR-0005` random-nonce XML guardrails with fail-closed citation grounding, and hardened FastAPI/CLI delivery surfaces. Sprint 3 introduced local baseline telemetry via `LogRedactionFilter` (`src/infrastructure/logging.py`) and in-memory counters (`SecurityMetricsRegistry` in `src/infrastructure/observability/metrics.py`).

However, this local baseline leaves critical security, operational, and privacy blind spots:
1. **Security & Intrusion Visibility (OWASP A09 / STRIDE Repudiation):** No unsampled structured security audit trail exists for administrative mutations (`admin.corpus.ingested`, API-key store changes, security configuration downgrades) or active intrusion signals (cross-tenant `403` BOLA probing, `401`/`429` brute-forcing, AST DoS attempts, SSRF blocks, prompt-injection breakouts, and fail-closed citation quarantines).
2. **System Health, Stage Latency & Cost Visibility:** No distributed traces or latency histograms split across pipeline stages (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`), nor persistent low-cardinality counters for upstream `502`/`503` outages, LLM token usage, or the `€0` `short_circuit` ratio.
3. **Agentic / LLM Traceability & Exfiltration Risk:** Enabling third-party observability SDKs with default settings (e.g., Sentry local variables/PII or LangSmith raw prompt logging) would exfiltrate proprietary customer source code, `.env`-adjacent repository trees, and confidential `internal_policy` clauses outside the trust boundary, violating `ADR-0005`.

**Goal:** Deliver `ADR-0006`'s **four-pillar, privacy-preserving observability and security auditing architecture**—strictly isolated behind a pure domain `TelemetryPort`, composed via a single-adapter three-mode `.env`-driven factory, protected by a unified fail-closed privacy scrubber shared with `logging.py`, backed by an optional loopback-only local `observability` Docker Compose profile, and packaged with deterministic supply-chain verification and git-ignored dependency inventory tooling.

### Traceability
- **Master Spec:** `specs/000-master-spec.md` — Section 4 (Architecture & Coding Rules), Section 5 (Tech Stack), and Section 6 (Sprint 4 — Privacy-Preserving Observability & Security Audit Trail).
- **Orchestrator Policy:** `.agent/rules/00-sdd-orchestrator.md` (Section 1 — Non-Negotiable Architectural Invariants & E2E Testing Standard).
- **Binding ADRs & Threat Model:**
  - `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal boundaries & AST-enforced domain purity)
  - `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-cost `€0` short-circuiting & immutable `needs_human_review`)
  - `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` (Random-nonce XML untrusted context isolation & fail-closed grounding)
  - `docs/adr/0006-privacy-preserving-observability.md` (Four-pillar observability, 3-mode `.env` model, scrubber invariants, security audit catalog & verification gates)
  - `docs/security/threat-model.md` (Trust Boundary `TB-6`, Threats `T-06` and `T-09`)

---

## 2. Scope & Non-Goals

### In Scope (Sprint 4)
1. **Pure Domain Telemetry Port (`src/domain/ports/telemetry.py`):** Minimal, SDK-free `TelemetryPort` protocol and pure domain event/metric DTOs (`ADR-0001`), with all adapters—including `NoOpTelemetryAdapter`—confined to `src/infrastructure/observability/`.
2. **Single-Adapter, Three-Mode `.env`-Driven Operating Model:** Dynamic startup composition (`CompositeTelemetryAdapter` / factory) supporting **Mode 0 (Off by default)**, **Mode 1 (Local Self-Hosted)**, **Mode 2 (Cloud/SaaS)**, and hybrid `.env` combinations without environment-specific code forks.
3. **Configuration Hardening (`ObservabilitySettings`):** Typed configuration with `SecretStr` credential protection, SSRF URL validation, non-loopback `https://` enforcement in `production`, and fail-closed startup checks.
4. **Unified Fail-Closed Privacy Scrubber & `logging.py` Integration:** Mandatory `scrubber.py` pipeline shared/delegated by `LogRedactionFilter`, stripping JSON-quoted secrets, `KEY=val` credentials, `<untrusted_context_*>` / `<scanned_code_*>` XML blocks, inline code excerpts, and `NormativeChunk.content`, and dropping outbound telemetry fail-closed on scrubber errors.
5. **Fail-Open Exporter Resilience:** Bounded async queues, short timeouts, and drop-on-full semantics so telemetry/collector outages never block or fail compliance audits or CLIs.
6. **Dedicated `HMAC-SHA256` Pseudonymization:** Tenant, actor, and client-IP hashing via `OBSERVABILITY_HMAC_KEY`, completely decoupled from `AUDIT_API_KEYS_JSON`.
7. **Unsampled Immutable Security Audit Trail (`security_audit.py`):** Structured `clausecheck.security.audit` JSON records active even in Mode 0, defaulting to `stderr` locally to keep CLI `stdout` JSON uncorrupted, with optional rotating file output under git-ignored `logs/`.
8. **OpenTelemetry Traces & Low-Cardinality Metrics:** `ScrubbingSpanProcessor`, 5 pipeline spans, 7 bounded-label metrics, backward-compatible `SecurityMetricsRegistry` bridge, and an optional bearer-protected `/metrics` endpoint (disabled by default in `production`).
9. **Hardened Sentry Error & APM Alerting:** Non-overridable `send_default_pii=False` and `include_local_variables=False`, scrubbed `before_send` / `before_send_transaction` hooks, and `502`/`503`/fatal exception reporting.
10. **Dual-Mode Opt-In LLM & LangGraph Tracing:** `OBSERVABILITY_LLM_BACKEND=none|langfuse|langsmith` (default `none`) with mandatory scrubbing wrapper.
11. **Full Surface Instrumentation:** Wiring across `LangGraphAuditEngine`, FastAPI `app.py` (including `_lifespan` flush/shutdown), `cli/audit.py`, and `cli/ingest.py`.
12. **Local `observability` Docker Compose Profile & Log Rotation:** Optional `observability` profile in `docker-compose.yml` bound strictly to `127.0.0.1` for Mode 1 local trace/metric/log correlation by `trace_id`, plus `json-file` log rotation (`max-size: "10m"`, `max-file: "5"`).
13. **Deterministic Supply-Chain Pinning & Local Inventory:** Minimal observability SDK additions in `pyproject.toml` and `uv.lock` verified by `uv lock --check` and `uv run pip-audit --strict --skip-editable`, plus a local dependency inventory generator writing to git-ignored `.local/dependency-inventory.md` (and/or `.json`).

### Non-Goals (Explicitly Deferred)
- **`FastMCP` IDE Server**, Model Card / Art. 50 Transparency Notice generators, **SARIF** exporter, and GitHub Actions PR/Code-Scanning gates — deferred to **Sprint 5** *(which will plug `surface="mcp"` into Sprint 4's `TelemetryPort`)*.
- **Cloud Deployment, Off-Host SIEM/WORM Shipping Manifests, PostgreSQL `pgaudit`/DDL Policies, Production P1/P2 Alerting Dashboards, Ragas 20-Case Evaluation Suite, and OAuth2/OIDC Auth Hardening** — deferred to **Sprint 6**.
- **Replaying Raw Customer Source Code or Raw `internal_policy` Clauses in SaaS Dashboards** — permanently out of scope and strictly prohibited across all environments.

---

## 3. Functional Requirements

#### `[REQ-01]` Pure Domain `TelemetryPort` Contract & Hexagonal Purity (`ADR-0001`)
- `src/domain/ports/telemetry.py` MUST define a pure domain `TelemetryPort` (`Protocol`) and immutable pure domain DTOs/type aliases (`TelemetrySurface`, `AuditEventSeverity`, `AuditEventOutcome`, `SecurityAuditEvent`, `TelemetrySpanHandle`).
- `src/domain/` and `src/application/` MUST contain **zero** imports of `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, `prometheus_client`, or any telemetry/I/O library.
- **All** concrete implementations of `TelemetryPort`—including `NoOpTelemetryAdapter` for Mode 0, unit tests, and offline CLI execution—MUST reside exclusively under `src/infrastructure/observability/`, never inside `src/domain/`.
- `TelemetryPort` MUST expose surface-agnostic, SDK-agnostic operations covering:
  1. `start_span(name, attributes=...)` context manager returning a minimal `TelemetrySpanHandle` (`set_attribute`, `record_exception`),
  2. `record_audit_request(surface, duration_seconds, short_circuited, grounding_status)`,
  3. `record_stage_duration(stage, duration_seconds)` for the 5 pipeline stages (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`),
  4. `record_http_error(status_code, error_code)`,
  5. `record_security_event(event_type, amount=1)`,
  6. `emit_security_audit(event: SecurityAuditEvent)`,
  7. `record_llm_usage(provider, model, input_tokens, output_tokens)`,
  8. `capture_exception(exc, context=...)`,
  9. `get_llm_callbacks() -> Sequence[object]` (returning opaque objects so domain/application code never references LangChain/Langfuse/LangSmith types), and
  10. `flush()` and `shutdown()`.

#### `[REQ-02]` Single-Adapter, Three-Mode `.env`-Driven Operating Model
- ClauseCheck MUST compose telemetry dynamically at startup via a single protocol-driven factory (`build_telemetry_adapter(settings)`) returning either `NoOpTelemetryAdapter` or `CompositeTelemetryAdapter` wrapping active backends solely from `.env` configuration:
  - **Mode 0 — Off (Default):** When `SENTRY_DSN`, `OTEL_EXPORTER_OTLP_ENDPOINT` are empty, `OBSERVABILITY_METRICS_ENABLED=false`, and `OBSERVABILITY_LLM_BACKEND="none"`, external exporters MUST be disabled (`NoOpTelemetryAdapter` for outbound channels; zero outbound network sockets opened), while local `security_audit.py` emission remains active.
  - **Mode 1 — Local Self-Hosted:** Configuring loopback endpoints (e.g., `OTEL_EXPORTER_OTLP_ENDPOINT="http://localhost:4318"` and/or `LANGFUSE_HOST="http://localhost:3001"`) ships spans, metrics, and LLM traces exclusively to the local `observability` Docker Compose stack without external SaaS accounts.
  - **Mode 2 — Cloud / SaaS & Hybrid Combinations:** Configuring managed `https://` DSNs/endpoints activates the exact same adapters and `scrubber.py` pipeline, and supports hybrid mixes (e.g., cloud Sentry + local OTLP collector) without code changes.

#### `[REQ-03]` `ObservabilitySettings` Configuration, Anti-SSRF & Production TLS Enforcement
- `src/infrastructure/config.py` MUST define `ObservabilitySettings(BaseSettings)` covering:
  - `observability_hash_tenant_id: bool = False`
  - `observability_hmac_key: SecretStr | None = None`
  - `otel_exporter_otlp_endpoint: str | None = None`
  - `otel_service_name: str = "clausecheck"`
  - `otel_export_timeout_seconds: float = 2.0` (bounded `> 0.0` and `<= 10.0`)
  - `observability_metrics_enabled: bool = False`
  - `observability_metrics_token: SecretStr | None = None`
  - `sentry_dsn: SecretStr | None = None`
  - `sentry_traces_sample_rate: float = 0.0` (bounded `0.0..1.0`)
  - `observability_llm_backend: Literal["none", "langfuse", "langsmith"] = "none"`
  - `langfuse_host: str | None = None`
  - `langfuse_public_key: str | None = None`
  - `langfuse_secret_key: SecretStr | None = None`
  - `langsmith_api_key: SecretStr | None = None`
  - `langsmith_project: str = "clausecheck"`
  - `security_audit_stream: Literal["stderr", "stdout"] = "stderr"`
  - `security_audit_log_file: str | None = None` (optional rotating local audit log path confined to `logs/`, disabled by default)
- **Anti-SSRF URL Validation:** Non-empty `otel_exporter_otlp_endpoint`, `langfuse_host`, and `sentry_dsn` MUST validate as `http` or `https` URLs with a non-empty hostname (rejecting `file://`, `ftp://`, `javascript:`, or empty hosts).
- **Production TLS Invariant:** When `ENVIRONMENT="production"`, `ObservabilitySettings` (or startup validation paired with `SecuritySettings.environment`) MUST reject plain `http://` schemes for non-loopback `otel_exporter_otlp_endpoint` or `langfuse_host` targets (only `localhost`, `127.0.0.1`, and `::1` may use `http://`; external targets MUST use `https://`), and MUST require `https://` for `sentry_dsn`.
- **Backend Credential Completeness:** Selecting `observability_llm_backend="langfuse"` MUST require non-empty `langfuse_host`, `langfuse_public_key`, and `langfuse_secret_key`; selecting `"langsmith"` MUST require non-empty `langsmith_api_key`.
- **Startup Failure Mode:** Configuration validation errors (missing HMAC key when hashing enabled, insecure non-loopback `http://` in `production`, incomplete LLM backend credentials, or missing `/metrics` bearer token in `production`) MUST fail closed at startup with an explicit `ValueError`/`DomainError` without exposing secret values.

#### `[REQ-04]` Unified Fail-Closed Privacy Scrubber (`scrubber.py`) & `logging.py` Integration
- `src/infrastructure/observability/scrubber.py` MUST provide a single canonical scrubbing engine reused across OTel `SpanProcessor`, Sentry `before_send` / `before_send_transaction`, `security_audit.py`, `llm_tracing.py`, and `LogRedactionFilter` (`src/infrastructure/logging.py`).
- **Recursive Key & Secret Pattern Redaction:**
  - Recursively scrub mappings, sequences, and object attributes whose key names match sensitive identifiers (`api_key`, `api_token`, `secret`, `token`, `password`, `authorization`, `x-api-key`, `cookie`, `dsn`, `database_url`, `hmac_key`, `audit_api_keys_json`).
  - Apply hardened regex redaction covering both unquoted `KEY=val` / `KEY: val` and **JSON-quoted** patterns (`"api_key": "val"`, `"x-api-key": "val"`, `"authorization": "Bearer ..."`, `"sentry_dsn": "..."`), provider token prefixes (`AIza...`, `gsk_...`, `sk-...`, `sk-lf-...`, `lsv2_...`), `Bearer ...`, `X-API-Key: ...`, and credentialed database/DSN URIs (`postgresql*://user:pass@host`, `https://key@sentry.io/...`).
- **Zero Source Code & Internal Policy Export:**
  - Strip all `<untrusted_context_*>...</untrusted_context_*>` and `<scanned_code_*>...</scanned_code_*>` XML blocks (including case-insensitive or multiline variants), `code_excerpts`, `inline_payload` contents, `README.md` bodies, raw `evidence` snippets, and raw `NormativeChunk.content` (especially `source_type="internal_policy"`).
  - Replace stripped blocks with deterministic structural summaries only (`payload_bytes`, `file_count`, `signal_count`, and optional SHA-256 content digest).
- **`logging.py` Unification:** `redact_sensitive_text()` and `LogRedactionFilter` in `src/infrastructure/logging.py` MUST delegate to or share the canonical regex/XML-scrubbing rules from `scrubber.py` so structured application logs automatically redact JSON-quoted secrets and `<untrusted_context_*>`/`<scanned_code_*>` payloads as well.
- **Fail-Closed Privacy Rule:** Every outbound telemetry channel MUST execute scrubbing inside a defensive boundary. If `scrubber.py` raises any unexpected exception while sanitizing an outbound span, Sentry event, security audit record, or LLM trace payload, the outbound payload MUST be **dropped** (never emitted unscrubbed) and `clausecheck_telemetry_scrubber_dropped_total{channel=...}` MUST be incremented.

#### `[REQ-05]` Fail-Open Exporter Availability & Non-Blocking Delivery
- All external telemetry exporters (OTel OTLP batch processors, Sentry HTTP transport, Langfuse/LangSmith callbacks) MUST operate with bounded async queues, short configured timeouts (`otel_export_timeout_seconds`), and drop-on-full semantics.
- Collector outages, DNS failures, HTTP `5xx`/`429` responses from observability providers, or invalid external sockets MUST degrade gracefully (emitting at most a redacted warning) and MUST NEVER raise unhandled exceptions into or delay/fail `POST /api/v1/audit`, `run_audit_cli`, or `run_ingest_cli`.

#### `[REQ-06]` Dedicated `HMAC-SHA256` Tenant, Actor & Source-IP Pseudonymization
- When `OBSERVABILITY_HASH_TENANT_ID=true`, `tenant_id`, `actor_id`, and `client_ip` placed in telemetry attributes or `SecurityAuditEvent` records MUST be pseudonymized deterministically using `HMAC-SHA256` keyed exclusively by `OBSERVABILITY_HMAC_KEY` (formatted as a fixed-length lowercase hex prefix/digest).
- `OBSERVABILITY_HMAC_KEY` MUST remain completely decoupled from `AUDIT_API_KEYS_JSON` (rotating API keys MUST NOT alter tenant audit hashes, and rotating HMAC keys MUST NOT affect authentication).
- Enabling `OBSERVABILITY_HASH_TENANT_ID=true` when `OBSERVABILITY_HMAC_KEY` is missing or blank MUST fail closed at startup; static fallback salts/keys are strictly forbidden.
- When `OBSERVABILITY_HASH_TENANT_ID=false` in local development (`ENVIRONMENT="development"`), non-sensitive structural identifiers or deterministic placeholders (`"local"`, `"system"`) may be emitted, while startup in `ENVIRONMENT="production"` with `OBSERVABILITY_HASH_TENANT_ID=false` MUST emit a P1 `admin.security.config_downgrade` audit event (`[REQ-07]`).

#### `[REQ-07]` Unsampled Immutable Security Audit Trail (`security_audit.py`)
- `src/infrastructure/observability/security_audit.py` MUST emit unsampled, single-line JSON records matching the `ADR-0006` minimum schema:
  - `event_id` (UUID4 string), `timestamp_utc` (ISO-8601 UTC), `event_type`, `severity` (`CRITICAL | HIGH | MEDIUM | LOW`), `surface` (`api | cli | mcp | db | config`), `actor_hash`, `tenant_hash`, `source_ip_hash`, `target_resource`, `outcome` (`SUCCESS | DENIED | BLOCKED | FAILED`), `trace_id` (active OTel 32-hex trace ID or `null`), and scrubbed `metadata` (zero raw source code, secrets, or `internal_policy` text).
- **Mandatory Event Catalog Coverage in Sprint 4:**
  - `admin.corpus.ingested` (on corpus ingestion: `documents_processed`, `chunks_persisted`, `norm_names`, `tenant_hash`),
  - `admin.auth.keys_loaded` / `admin.auth.keys_changed` / `admin.auth.store_503` (key count + SHA-256 digest of key-store state, never raw keys),
  - `admin.security.config_downgrade` (startup with `ENVIRONMENT=development`, `ALLOW_DEV_UNAUTHENTICATED=true`, or `OBSERVABILITY_HASH_TENANT_ID=false` in `production`),
  - `security.auth.failed` (`401`),
  - `security.auth.tenant_mismatch` (`403` BOLA),
  - `security.rate_limited` (`429`),
  - `security.app.ast_dos` (AST recursion/memory/bomb warning),
  - `security.app.prompt_injection` (breakout tag/nonce neutralization),
  - `security.app.citation_quarantined` (fail-closed citation rejection), and
  - `security.app.ssrf_blocked` (rejected non-HTTP or blocked external URL).
- **Local Stream & Rotation Guarantees:**
  - `security_audit.py` MUST remain active even in **Mode 0** so local forensic audit trails never go dark.
  - Default output stream MUST be `stderr` (`SECURITY_AUDIT_STREAM=stderr`) so CLI commands (`cli.audit`, `cli.ingest`) emitting structured JSON reports to `stdout` are never corrupted by interleaved audit lines.
  - Optional local file logging (`SECURITY_AUDIT_LOG_FILE`) MUST write only within the git-ignored `logs/` directory using bounded rotating file handling (e.g., `10 MB` max size, `5` backups) and reject path traversal outside `logs/`.

#### `[REQ-08]` OpenTelemetry Distributed Spans & `ScrubbingSpanProcessor`
- `src/infrastructure/observability/otel.py` MUST configure an isolated `TracerProvider` and `MeterProvider` when `OTEL_EXPORTER_OTLP_ENDPOINT` (or internal Prometheus reader) is active, attaching a mandatory `ScrubbingSpanProcessor` that sanitizes span names/attributes/events via `scrubber.py` before any batch processor or exporter sees them.
- **Required Pipeline Spans:**
  1. `clausecheck.audit.request` (`surface`, `tenant_hash`, `as_of_date`, `force_llm_audit`, `short_circuited`, `grounding_status`)
  2. `clausecheck.prefilter.scan` (`file_count`, `signal_count`, `shadow_ai_detected`, `warning_count`, `duration_ms`)
  3. `clausecheck.rag.retrieve` (`query_count`, `rrf_candidates`, `selected_chunks`, `public_law_count`, `internal_policy_count`, `xref_hops`, `unresolved_xref_count`)
  4. `clausecheck.llm.audit` (`provider`, `model`, `prompt_tokens`, `completion_tokens`, `retry_count`, `citation_self_corrections`)
  5. `clausecheck.grounding.verify` (`candidate_count`, `verified_count`, `quarantined_count`, `needs_human_review`)
- Active OTel `trace_id` MUST propagate into `SecurityAuditEvent.trace_id` and structured logs when a span is active, enabling cross-correlation in local Mode 1 Tempo/Grafana/Loki or cloud backends.

#### `[REQ-09]` Low-Cardinality Operational & Security Metrics
- Implement all 7 OTel/Prometheus metrics defined in `ADR-0006` with strictly bounded label allowlists:
  1. `clausecheck_audit_duration_seconds` (Histogram; labels: `surface`, `short_circuited`, `grounding_status`)
  2. `clausecheck_stage_duration_seconds` (Histogram; labels: `stage`: `prefilter | rag_retrieve | xref_resolve | llm_audit | citation_verify`)
  3. `clausecheck_audit_requests_total` (Counter; labels: `surface`, `grounding_status`, `short_circuited`)
  4. `clausecheck_http_errors_total` (Counter; labels: `status_class`: `4xx | 5xx`, `error_code`)
  5. `clausecheck_security_events_total` (Counter; labels: `event_type`: `auth_401 | auth_store_503 | tenant_403 | allowlist_422 | rate_limit_429 | ssrf_blocked | ast_dos | prompt_injection | citation_quarantined | admin_change`)
  6. `clausecheck_telemetry_scrubber_dropped_total` (Counter; labels: `channel`: `otel | sentry | siem | llm | log`)
  7. `clausecheck_llm_tokens_total` (Counter; labels: `provider`, `model`, `token_type`: `input | output`)
- **Cardinality DoS Prohibition:** Metrics MUST reject or strip unbounded attributes (`tenant_id`, `tenant_hash`, raw IP, request UUID, file paths, or arbitrary exception strings). Per-tenant/per-IP forensic attribution belongs exclusively in `SecurityAuditEvent`.
- **Backward Compatibility:** Retain `SecurityMetricsRegistry` (`src/infrastructure/observability/metrics.py`) for fast unit-test inspection and synchronize its counters with `TelemetryPort` security events.

#### `[REQ-10]` Protected Optional `/metrics` Endpoint
- `GET /metrics` MUST NOT be registered/exposed when `OBSERVABILITY_METRICS_ENABLED=false` (the secure default in `production`), returning `404`.
- When `OBSERVABILITY_METRICS_ENABLED=true`:
  - In `ENVIRONMENT="production"`, `OBSERVABILITY_METRICS_TOKEN` MUST be configured at startup (fail closed if missing) and every `GET /metrics` request MUST verify `Authorization: Bearer <token>` in constant time (`hmac.compare_digest`), returning `401` with `WWW-Authenticate: Bearer` on failure.
  - Responses MUST emit Prometheus text exposition format containing only the low-cardinality metrics from `[REQ-09]` and zero secrets/PII.

#### `[REQ-11]` Hardened Sentry Error & APM Alerting (`sentry.py`)
- When `SENTRY_DSN` is configured, `src/infrastructure/observability/sentry.py` MUST initialize `sentry_sdk` with `send_default_pii=False` and `include_local_variables=False` hardcoded (immune to environment overrides).
- Both `before_send` and `before_send_transaction` hooks MUST invoke `scrubber.py` to strip HTTP request bodies, sensitive headers (`X-API-Key`, `Authorization`, `Cookie`), exception local context, inline code, XML blocks, and secrets; if scrubbing raises an error, the hook MUST return `None` (fail-closed drop) and increment `clausecheck_telemetry_scrubber_dropped_total{channel="sentry"}`.
- Capture upstream provider outages (`502` `LLMProviderError`, `EmbeddingProviderError`, `EmbeddingDimensionError`), persistence unavailability (`503` `SQLAlchemyError`), and unhandled `500` worker errors without exposing raw customer code or credentials.

#### `[REQ-12]` Dual-Mode Opt-In LLM & LangGraph Tracing (`llm_tracing.py`)
- `src/infrastructure/observability/llm_tracing.py` MUST support `OBSERVABILITY_LLM_BACKEND`:
  - `"none"` (default): returns empty callback sequence (`()`).
  - `"langfuse"`: initializes a scrubbed Langfuse LangChain callback handler targeting `LANGFUSE_HOST` (local Mode 1 container or VPC/SaaS `https://` endpoint).
  - `"langsmith"`: initializes a scrubbed LangSmith callback wrapper targeting `LANGSMITH_PROJECT`.
- **Mandatory Payload Scrubbing:** Any prompt/input/output/metadata passed through LLM callbacks MUST be scrubbed via `scrubber.py` (removing `<untrusted_context_*>`, `<scanned_code_*>`, raw `NormativeChunk.content`, and secrets, leaving structural metadata and token/latency metrics) before export, dropping fail-closed on scrubber failure.

#### `[REQ-13]` End-to-End Instrumentation Across Audit Engine, API & CLIs
- `LangGraphAuditEngine` (`src/infrastructure/audit/graph.py`) MUST accept an optional `TelemetryPort` (defaulting to `NoOpTelemetryAdapter` when omitted), wrap each audit run and stage (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`) in spans + duration histograms, record LLM token usage when available from provider metadata, and emit security events for `prompt_injection`, `citation_quarantined`, and `short_circuit`.
- FastAPI `create_app()` (`src/infrastructure/entrypoints/api/app.py`) MUST wire `TelemetryPort` (overridable for testing or built from `ObservabilitySettings`), emit `admin.auth.keys_loaded` / `admin.security.config_downgrade` at startup, emit unsampled `security_audit.py` + `record_security_event` + `record_http_error` across `401`, `403`, `422`, `429`, `502`, `503` handlers, attach `trace_id` correlation, and invoke `telemetry.flush()` / `telemetry.shutdown()` in `_lifespan` shutdown.
- `run_audit_cli` (`src/infrastructure/entrypoints/cli/audit.py`) and `run_ingest_cli` (`src/infrastructure/entrypoints/cli/ingest.py`) MUST wire `TelemetryPort` with `surface="cli"`, emit `admin.corpus.ingested` on successful ingestion, record `ast_dos` warnings, flush telemetry in `finally`, and keep `stdout` strictly reserved for clean CLI JSON output.

#### `[REQ-14]` Static Purity, Security Verification Gates & Safe Test Fixtures
- Extend `tests/unit/test_domain_purity.py` to forbid `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, and `prometheus_client` in `src/domain/` and `src/application/`, and assert that `NoOpTelemetryAdapter` is absent from `src/domain/`.
- All unit, integration, and E2E tests MUST use synthetic, low-entropy test fixtures (`"AIza" + "0" * 16`, `"sk-lf-" + "0" * 16`, etc.) so CI `gitleaks` scanning produces zero false positives.
- Sprint 4 MUST include `@pytest.mark.e2e` coverage under `tests/e2e/` exercising all modified/added external delivery surfaces (FastAPI HTTP API + `/metrics` + CLI `audit` & `ingest` subprocesses) against real PostgreSQL/`pgvector` with mandatory secret-leakage assertions, security boundary checks, and deterministic `finally` cleanup (`TRUNCATE` + `dispose()`).

#### `[REQ-15]` Optional Local `observability` Docker Compose Profile & Log Rotation
- `docker-compose.yml` MUST add an optional `profiles: ["observability"]` stack—disabled by default when running `docker compose up`—comprising a local OpenTelemetry Collector plus local trace/metric/log inspection services (Grafana + Tempo + Prometheus + Loki, or equivalent lightweight OTLP/Prometheus/Loki stack, and optionally self-hosted Langfuse UI/collector) configured so Mode 1 works completely offline with zero external SaaS accounts.
- Every service port exposed on the host in the `observability` profile MUST bind exclusively to `127.0.0.1` (never `0.0.0.0`).
- All Docker services in `docker-compose.yml` (including `postgres` and `observability` services) MUST configure bounded Docker log rotation:
  ```yaml
  logging:
    driver: "json-file"
    options:
      max-size: "10m"
      max-file: "5"
  ```
- Local runs MUST keep `SECURITY_AUDIT_STREAM=stderr` by default so CLI `stdout` JSON remains parseable, while supporting and documenting optional rotating file output under git-ignored `logs/`.

#### `[REQ-16]` Deterministic Supply-Chain Dependencies & Local Git-Ignored Inventory
- Add the minimal required observability SDKs to `pyproject.toml` and lock them deterministically in `uv.lock`:
  - `opentelemetry-api`
  - `opentelemetry-sdk`
  - `opentelemetry-exporter-otlp-proto-http`
  - `sentry-sdk`
  - `langfuse`
  - `langsmith`
  *(and Prometheus client/OTel Prometheus exporter if needed for `[REQ-10]`, kept minimal and CVE-free).*
- Dependency locking and auditing MUST pass `uv lock --check` and `uv run pip-audit --strict --skip-editable` with zero unpatched high/known CVEs, alongside `uv run bandit -c pyproject.toml -r src -ll`.
- Provide a local dependency inventory utility/script (invocable via `uv run` without requiring network access) that inspects `pyproject.toml`, `uv.lock`, and the active environment (`uv tree` / `importlib.metadata` / `uv pip list` equivalent), distinguishes **direct vs. transitive** dependencies with resolved versions and licenses/purposes, includes a concise CVE triage & remediation playbook (`uv lock --upgrade-package ...`, `pip-audit --strict`), and writes the generated report to `.local/dependency-inventory.md` (and/or `.local/dependency-inventory.json`).
- `.gitignore` MUST explicitly ignore `.local/` and `logs/` so generated dependency inventories and local audit log files are never staged or committed to Git.

---

## 4. Security & Compliance Invariants

1. **Hexagonal Domain Purity (`ADR-0001`):** `src/domain/` and `src/application/` contain zero observability SDK imports, zero `os.environ` access, and zero adapters; verified automatically via AST checks (`test_domain_purity.py`).
2. **Zero-Persistence & Zero-Exfiltration of Client Code & Policies (`ADR-0005`, `ADR-0006`):** Proprietary customer code, `.env` values, `<untrusted_context_*>`, `<scanned_code_*>`, and `NormativeChunk.content` (`internal_policy`) MUST NEVER leave the process via OTel spans, Sentry events, SIEM logs, or LLM trace payloads, nor be written to disk/DB.
3. **Privacy Fail-Closed / Availability Fail-Open Asymmetry:** A failure inside `scrubber.py` MUST drop the outbound telemetry payload rather than emit unredacted data; a failure inside any telemetry exporter/collector MUST NOT crash or delay compliance auditing.
4. **Multi-Tenant Isolation & Pseudonymization:** All telemetry correlation across tenants uses `HMAC-SHA256` keyed by `OBSERVABILITY_HMAC_KEY` (decoupled from `AUDIT_API_KEYS_JSON`), and PostgreSQL audit queries preserve `tenant_id = :tenant_id OR source_type = 'public_law'`.
5. **Zero-Cost Short-Circuit Preservation (`ADR-0004`):** Instrumenting `LangGraphAuditEngine` MUST NOT introduce database, embedding, or LLM calls when `requires_llm_audit=False` (`€0` path remains untouched).
6. **Forbidden Unsafe Primitives & Supply-Chain Integrity:** Zero `eval`, `exec`, `pickle`, `marshal`, unsafe `yaml.load`, or `subprocess(..., shell=True)` anywhere in `src/` (including the dependency inventory helper); `.local/` and `logs/` stay excluded from Git and Docker image contexts (`.dockerignore`).

---

## 5. Acceptance Criteria (Given / When / Then)

#### `AC-01` Hexagonal Purity & Adapter Placement (`[REQ-01]`, `[REQ-14]`)
- **Given** all Python modules under `src/domain/` and `src/application/`,
- **When** `uv run pytest tests/unit/test_domain_purity.py -v` executes,
- **Then** zero imports of `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, `prometheus_client`, or `infrastructure` exist in `src/domain/` or `src/application/`, and `NoOpTelemetryAdapter` lives strictly under `src/infrastructure/observability/`.

#### `AC-02` Mode 0 Default Zero Outbound Traffic & Local Audit Continuity (`[REQ-02]`, `[REQ-07]`)
- **Given** default Mode 0 settings (`OTEL_EXPORTER_OTLP_ENDPOINT=""`, `SENTRY_DSN=""`, `OBSERVABILITY_LLM_BACKEND="none"`, `OBSERVABILITY_METRICS_ENABLED=false`),
- **When** `POST /api/v1/audit` or `cli.audit` executes an audit with `401`/`403` or guardrail events,
- **Then** zero outbound telemetry network sockets are opened, external telemetry uses `NoOpTelemetryAdapter`, and `security_audit.py` still emits scrubbed `clausecheck.security.audit` JSON records locally.

#### `AC-03` Mode 1 Local Docker Profile Loopback & `trace_id` Correlation (`[REQ-02]`, `[REQ-08]`, `[REQ-15]`)
- **Given** `docker-compose.yml` parsed for service definitions and profiles,
- **When** inspecting default `docker compose up` vs. `--profile observability`,
- **Then** the `observability` services are excluded from the default profile, bind **only** to `127.0.0.1` ports, enforce `logging: driver: json-file` with `max-size: "10m"` and `max-file: "5"`, and Mode 1 telemetry emits correlated `trace_id` values across OTel spans and `SecurityAuditEvent` JSON records.

#### `AC-04` Production TLS & Anti-SSRF Startup Guard (`[REQ-03]`)
- **Given** `ENVIRONMENT="production"` and `OTEL_EXPORTER_OTLP_ENDPOINT="http://otel.external.example:4318"` (or `LANGFUSE_HOST="http://langfuse.external.example"` or `file:///etc/passwd`),
- **When** `ObservabilitySettings` / startup validation executes,
- **Then** initialization fails closed with a configuration validation error, whereas `http://127.0.0.1:4318` or `https://otel.external.example:4318` is accepted.

#### `AC-05` HMAC Pseudonymization Fail-Closed Invariant (`[REQ-06]`)
- **Given** `OBSERVABILITY_HASH_TENANT_ID=true` and `OBSERVABILITY_HMAC_KEY` unset or empty,
- **When** `ObservabilitySettings` or telemetry factory initializes,
- **Then** startup fails closed without falling back to a static key; when `OBSERVABILITY_HMAC_KEY` is provided, `tenant_id` and `client_ip` emit deterministic `HMAC-SHA256` digests independent of `AUDIT_API_KEYS_JSON`.

#### `AC-06` Unified Scrubber & `logging.py` Secret/Code/Policy Redaction (`[REQ-04]`)
- **Given** synthetic payloads containing `.env` credentials, JSON-quoted `"api_key": "..."`, `X-API-Key`, `Bearer` tokens, credentialed PostgreSQL URIs, `<untrusted_context_{nonce}>...</untrusted_context_{nonce}>`, `<scanned_code_{nonce}>...</scanned_code_{nonce}>`, and `internal_policy` chunk text,
- **When** processed through `scrubber.py`, `LogRedactionFilter`, OTel `ScrubbingSpanProcessor`, Sentry `before_send`, `security_audit.py`, and `llm_tracing.py`,
- **Then** all secrets, raw code, XML blocks, and policy contents are replaced with `[REDACTED]` or structural counts/digests, leaving zero raw sensitive fragments in logs or exported payloads.

#### `AC-07` Fail-Closed Scrubber Exception Drop (`[REQ-04]`)
- **Given** an outbound span, Sentry event, SIEM record, or LLM trace payload where `scrubber.py` raises an unexpected `RuntimeError`,
- **When** the channel attempts to sanitize and emit the telemetry event,
- **Then** the outbound event is dropped (zero unscrubbed bytes sent to the exporter) and `clausecheck_telemetry_scrubber_dropped_total{channel=...}` increments by `1`.

#### `AC-08` Fail-Open Unreachable Collector Resilience (`[REQ-05]`)
- **Given** `OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:59999"` (closed port) or an unreachable `SENTRY_DSN` host,
- **When** `POST /api/v1/audit` or `cli.audit` runs an end-to-end compliance audit,
- **Then** the audit completes normally within bounded timeouts and returns the verified `AuditReport` without raising telemetry exceptions.

#### `AC-09` Unsampled Security Audit Events & CLI `stdout` Purity (`[REQ-07]`, `[REQ-13]`)
- **Given** corpus ingestion via `cli.ingest`, startup with `ENVIRONMENT=development` or `ALLOW_DEV_UNAUTHENTICATED=true`, or API requests triggering `401`, `403`, `429`, `ast_dos`, `prompt_injection`, or `citation_quarantined`,
- **When** each action completes,
- **Then** `security_audit.py` emits unsampled JSON records matching the schema (`event_id`, `timestamp_utc`, `event_type`, `severity`, `surface`, `actor_hash`, `tenant_hash`, `source_ip_hash`, `target_resource`, `outcome`, `trace_id`, `metadata`), and `cli.ingest` / `cli.audit` `stdout` remains valid pure JSON (audit records routed to `stderr` by default or `logs/` rotating file).

#### `AC-10` Low-Cardinality Metrics & Protected `/metrics` Endpoint (`[REQ-09]`, `[REQ-10]`)
- **Given** FastAPI configured with `ENVIRONMENT="production"`:
  - **When** `OBSERVABILITY_METRICS_ENABLED=false`, `GET /metrics` returns `404`.
  - **When** `OBSERVABILITY_METRICS_ENABLED=true` without `OBSERVABILITY_METRICS_TOKEN`, startup fails closed.
  - **When** `OBSERVABILITY_METRICS_ENABLED=true` with `OBSERVABILITY_METRICS_TOKEN` set, unauthenticated or wrong-token `GET /metrics` returns `401`, while a valid `Authorization: Bearer <token>` returns `200` with Prometheus metrics containing only bounded enum labels and zero `tenant_id`/IP/path labels.

#### `AC-11` Hardened Sentry Configuration (`[REQ-11]`)
- **Given** a non-empty `SENTRY_DSN`,
- **When** `sentry.py` initializes `sentry_sdk` and captures a `502` or `503` exception with synthetic request headers and local source variables in scope,
- **Then** `send_default_pii` is `False`, `include_local_variables` is `False`, and the transported envelope strips request bodies, `X-API-Key`/`Authorization`/`Cookie` headers, and source/secret strings.

#### `AC-12` Dual-Mode LLM Tracing Opt-In & Scrubbing (`[REQ-12]`)
- **Given** `OBSERVABILITY_LLM_BACKEND="none"` (default), `"langfuse"`, or `"langsmith"`,
- **When** `get_llm_callbacks()` runs during `LangGraphAuditEngine`,
- **Then** `"none"` yields `()` with zero external LLM tracing; `"langfuse"` / `"langsmith"` wrap callbacks with `scrubber.py` so `<untrusted_context_*>`, `<scanned_code_*>`, and `NormativeChunk.content` never leave the process.

#### `AC-13` Supply-Chain Lock, CVE Audit & Git-Ignored Local Inventory (`[REQ-16]`)
- **Given** the updated `pyproject.toml`, `uv.lock`, and `.gitignore`,
- **When** running `uv lock --check`, `uv run pip-audit --strict --skip-editable`, `uv run bandit -c pyproject.toml -r src -ll`, and the local dependency inventory generator,
- **Then** all checks exit `0`, `.local/dependency-inventory.md` is generated with direct vs. transitive packages and remediation guidance, and `git status --short` shows neither `.local/` nor `logs/` as tracked or untracked git candidates.

#### `AC-14` Per-Surface E2E Verification (`[REQ-13]`, `[REQ-14]`)
- **Given** live PostgreSQL/`pgvector`, real FastAPI app, and real `uv run` CLI subprocesses (`cli.ingest` and `cli.audit`),
- **When** `uv run pytest tests/e2e -m e2e -v` executes `tests/e2e/test_observability_e2e.py`,
- **Then** E2E tests verify (a) zero secret/code/policy leakage in `stdout`/`stderr`/HTTP responses/telemetry payloads, (b) `401`/`403` tenant isolation, `/metrics` bearer gating, and fail-open unreachable collector behavior, and (c) deterministic cleanup in `finally` (`TRUNCATE` + `dispose()`).
