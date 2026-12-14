# Implementation Tasks: Privacy-Preserving Observability, Security Audit Trail & Intrusion Alerting (`004-privacy-preserving-observability`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order. Do not skip verification commands between tasks. Maintain `ADR-0001`, `ADR-0004`, `ADR-0005`, and `ADR-0006` invariants throughout. All test fixtures MUST use synthetic low-entropy tokens (`"AIza" + "0" * 16`, `"sk-lf-" + "0" * 16`) so CI `gitleaks` passes cleanly.

---

## Phase 1: Domain Layer (`src/domain/`)

- [x] **TASK-01:** Add `ObservabilityConfigError`, pure `TelemetryPort` / `TelemetrySpanHandle` / `SecurityAuditEvent` DTOs, backward-compatible `surface` parameter on `AuditEngine`, and extended AST purity gate
  - **Files:** `src/domain/exceptions.py`, `src/domain/ports/telemetry.py`, `src/domain/ports/audit_engine.py`, `src/domain/ports/__init__.py`, `tests/unit/test_domain_purity.py`, `tests/unit/test_sprint4_telemetry_port.py`
  - **Covers:** `[REQ-01]`, `[REQ-13]`, `[REQ-14]`, `AC-01`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_sprint4_telemetry_port.py` asserting: (1) `ObservabilityConfigError` inherits from `DomainError`; (2) `SecurityAuditEvent` enforces `extra="forbid"`, frozen immutability, UTC normalization on `timestamp_utc`, and non-blank `event_type`/`target_resource`; (3) `TelemetryPort` and `TelemetrySpanHandle` are `@runtime_checkable` `Protocol`s with exact method signatures (`start_span`, `record_audit_request`, `record_stage_duration`, `record_http_error`, `record_security_event`, `emit_security_audit`, `record_llm_usage`, `capture_exception`, `get_llm_callbacks`, `flush`, `shutdown`); (4) `AuditEngine.run_audit` accepts `surface: TelemetrySurface = "api"` with backward-compatible default. Extend `tests/unit/test_domain_purity.py` to forbid `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, and `prometheus_client` in `src/domain/` and `src/application/`, and assert `NoOpTelemetryAdapter` does not exist anywhere under `src/domain/`.
    - **GREEN:** Add `ObservabilityConfigError` to `src/domain/exceptions.py`; implement `src/domain/ports/telemetry.py` using only stdlib (`collections.abc`, `contextlib`, `datetime`, `typing`, `uuid`) and pure `pydantic`; add `surface: TelemetrySurface = "api"` to `src/domain/ports/audit_engine.py`; re-export telemetry symbols in `src/domain/ports/__init__.py`.
    - **REFACTOR:** Confirm zero `os`, `sys`, `pathlib`, or SDK imports in `src/domain/` and verify `mypy --strict` passes cleanly.
  - **Verification:** `uv run pytest tests/unit/test_sprint4_telemetry_port.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: Application Layer (`src/application/`)

- [x] **TASK-02:** Propagate `surface: TelemetrySurface = "api"` through `RunComplianceAuditRequest` and `RunComplianceAuditUseCase`
  - **Files:** `src/application/dtos/audit.py`, `src/application/use_cases/run_compliance_audit.py`, `tests/unit/test_run_compliance_audit_use_case.py`
  - **Covers:** `[REQ-01]`, `[REQ-13]`, `AC-01`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_run_compliance_audit_use_case.py` to assert: (1) `RunComplianceAuditRequest` defaults `surface` to `"api"` and validates allowed `TelemetrySurface` literals; (2) `RunComplianceAuditUseCase.execute()` forwards `surface=request.surface` (e.g., `"cli"` vs `"api"`) to `AuditEngine.run_audit(...)`.
    - **GREEN:** Add `surface: TelemetrySurface = "api"` to `RunComplianceAuditRequest` in `src/application/dtos/audit.py` and forward `surface=request.surface` in `src/application/use_cases/run_compliance_audit.py`.
    - **REFACTOR:** Confirm existing fake `AuditEngine` test stubs accept `surface` and `test_domain_purity.py` remains green for `src/application/`.
  - **Verification:** `uv run pytest tests/unit/test_run_compliance_audit_use_case.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Infrastructure Layer, Supply Chain & Local Observability Stack

- [x] **TASK-03:** Pin minimal observability SDKs in `pyproject.toml`/`uv.lock`, update `.gitignore`/`.dockerignore`/`.env.example`, and verify supply-chain lock and CVE posture
  - **Files:** `pyproject.toml`, `uv.lock`, `.gitignore`, `.dockerignore`, `.env.example`, `tests/unit/test_observability_infra_and_inventory.py`
  - **Covers:** `[REQ-03]`, `[REQ-14]`, `[REQ-16]`, `AC-13`
  - **TDD Steps:**
    - **RED:** Create `tests/unit/test_observability_infra_and_inventory.py` (initial supply-chain/hygiene checks) asserting: (1) `pyproject.toml` declares `opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-exporter-otlp-proto-http`, `prometheus-client`, `sentry-sdk`, `langfuse`, and `langsmith`; (2) `.gitignore` and `.dockerignore` exclude `.local/` and `logs/`; (3) `.env.example` documents Sprint 4 `ObservabilitySettings` keys with safe Mode 0 defaults and zero real secrets.
    - **GREEN:** Add the minimal SDK dependencies to `pyproject.toml`, run `uv lock` and `uv sync --extra dev`, add `.local/` and `logs/` to `.gitignore` and `.dockerignore`, and document Mode 0–2 observability variables in `.env.example`.
    - **REFACTOR:** Run `uv lock --check` and `uv run pip-audit --strict --skip-editable` to confirm zero known vulnerabilities or lock drift.
  - **Verification:** `uv lock --check`; `uv run pip-audit --strict --skip-editable`; `uv run pytest tests/unit/test_observability_infra_and_inventory.py`

- [x] **TASK-04:** Generalize `validate_http_base_url` and implement `ObservabilitySettings` with anti-SSRF, production TLS, HMAC fail-closed, `logs/` traversal, and `/metrics` token guards
  - **Files:** `src/infrastructure/config.py`, `tests/unit/test_observability_config.py`
  - **Covers:** `[REQ-03]`, `[REQ-06]`, `[REQ-10]`, `AC-04`, `AC-05`, `AC-10`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_observability_config.py` covering: (1) Mode 0 defaults (`otel_exporter_otlp_endpoint=None`, `sentry_dsn=None`, `observability_llm_backend="none"`, `observability_metrics_enabled=False`, `security_audit_stream="stderr"`); (2) anti-SSRF rejection of `file://`, `ftp://`, or empty hostname on OTLP/Langfuse/Sentry URLs; (3) `validate_for_environment("production")` rejecting non-loopback `http://` (`http://otel.example.com:4318`) while allowing `http://127.0.0.1:4318`, `http://localhost:3001`, and `https://...`; (4) fail-closed `ObservabilityConfigError` when `observability_hash_tenant_id=True` without `observability_hmac_key`; (5) fail-closed error when `observability_metrics_enabled=True` in `production` without `observability_metrics_token`; (6) incomplete `langfuse` / `langsmith` credentials rejected; and (7) `security_audit_log_file` rejecting `../escape.log` or absolute paths outside `logs/`.
    - **GREEN:** Generalize `validate_http_base_url(..., error_cls=LLMProviderError, require_tls_for_non_loopback=False)` and implement `ObservabilitySettings` + `validate_for_environment()` in `src/infrastructure/config.py`.
    - **REFACTOR:** Ensure `SecretStr` fields never appear in exception messages and existing `LLMSettings`/`EmbeddingSettings` tests remain untouched and green.
  - **Verification:** `uv run pytest tests/unit/test_observability_config.py tests/unit/test_compliance_auditor_llms.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-05:** Implement unified fail-closed privacy scrubber (`scrubber.py`), `HMAC-SHA256` pseudonymization, and unify `LogRedactionFilter` (`logging.py`)
  - **Files:** `src/infrastructure/observability/scrubber.py`, `src/infrastructure/logging.py`, `tests/unit/test_observability_scrubber.py`, `tests/unit/test_logging_and_metrics.py`
  - **Covers:** `[REQ-04]`, `[REQ-06]`, `[REQ-14]`, `AC-05`, `AC-06`, `AC-07`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_observability_scrubber.py` and extend `tests/unit/test_logging_and_metrics.py` using synthetic low-entropy fixtures covering: (1) recursive dict/list/object scrubbing for sensitive keys (`api_key`, `secret`, `token`, `password`, `authorization`, `x-api-key`, `cookie`, `dsn`, `database_url`, `hmac_key`); (2) regex redaction of unquoted `KEY=val`, JSON-quoted `"api_key": "..."`, `"sentry_dsn": "..."`, `Bearer ...`, `X-API-Key: ...`, `AIza...`/`gsk_...`/`sk-...`/`sk-lf-...`/`lsv2_...`, and credentialed `postgresql+asyncpg://user:pass@host` / Sentry DSN URIs; (3) stripping `<untrusted_context_*>` and `<scanned_code_*>` XML blocks, `code_excerpts`, `inline_payload`, and `NormativeChunk.content` (`internal_policy`) into structural metadata (`payload_bytes`, `sha256`); (4) `LogRedactionFilter` and `redact_sensitive_text()` redacting JSON-quoted secrets and XML blocks identically; (5) `safe_scrub()` returning `(False, None)` and invoking drop callback on scrubber exceptions; and (6) `pseudonymize_identifier()` producing deterministic `HMAC-SHA256` digests decoupled from `AUDIT_API_KEYS_JSON`.
    - **GREEN:** Implement `src/infrastructure/observability/scrubber.py` and refactor `src/infrastructure/logging.py` (`redact_sensitive_text`, `LogRedactionFilter`, optional `trace_id` field in `JsonLogFormatter`) to delegate to `scrubber.scrub_text()`.
    - **REFACTOR:** Pre-compile regexes, verify depth guards against cyclic structures, and ensure all Sprint 3 `test_logging_and_metrics.py` assertions pass.
  - **Verification:** `uv run pytest tests/unit/test_observability_scrubber.py tests/unit/test_logging_and_metrics.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-06:** Expand `SecurityMetricsRegistry`, implement `NoOpTelemetryAdapter`, and implement unsampled `SecurityAuditEmitter` (`stderr` default + optional rotating file in `logs/`)
  - **Files:** `src/infrastructure/observability/metrics.py`, `src/infrastructure/observability/noop.py`, `src/infrastructure/observability/security_audit.py`, `tests/unit/test_security_audit_events.py`
  - **Covers:** `[REQ-01]`, `[REQ-02]`, `[REQ-06]`, `[REQ-07]`, `[REQ-09]`, `AC-01`, `AC-02`, `AC-05`, `AC-09`
  - **TDD Steps:**
    - **RED:** Write `tests/unit/test_security_audit_events.py` covering: (1) `SecurityMetricsRegistry` preserving all 7 Sprint 3 counters while supporting Sprint 4 counters (`tenant_403_total`, `auth_store_503_total`, `allowlist_422_total`, `ast_dos_total`, `ssrf_blocked_total`, `admin_change_total`, `telemetry_scrubber_dropped_total`); (2) `NoOpTelemetryAdapter` performing zero network I/O and mirroring security/request counters into `SecurityMetricsRegistry`; (3) `SecurityAuditEmitter` emitting single-line `clausecheck.security.audit` JSON records with all required schema keys (`event_id`, `timestamp_utc`, `event_type`, `severity`, `surface`, `actor_hash`, `tenant_hash`, `source_ip_hash`, `target_resource`, `outcome`, `trace_id`, `metadata`) to `stderr` by default (zero `stdout` output); (4) optional bounded `RotatingFileHandler` (`10m` / `5`) inside `logs/` rejecting paths outside `logs/`; and (5) fail-closed drop + `telemetry_scrubber_dropped_total` increment when `safe_scrub` fails inside `emit()`.
    - **GREEN:** Update `src/infrastructure/observability/metrics.py` and implement `src/infrastructure/observability/noop.py` and `src/infrastructure/observability/security_audit.py`.
    - **REFACTOR:** Ensure `SecurityAuditEmitter` handles closed/broken stream errors fail-open without propagating exceptions.
  - **Verification:** `uv run pytest tests/unit/test_security_audit_events.py tests/unit/test_domain_purity.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-07:** Implement `OTelTelemetryAdapter` (`ScrubbingSpanProcessor`, 5 spans, 7 low-cardinality metrics, Prometheus exposition) and hardened `SentryTelemetryAdapter`
  - **Files:** `src/infrastructure/observability/otel.py`, `src/infrastructure/observability/sentry.py`, `tests/unit/test_telemetry_adapters.py`
  - **Covers:** `[REQ-04]`, `[REQ-05]`, `[REQ-08]`, `[REQ-09]`, `[REQ-10]`, `[REQ-11]`, `AC-06`, `AC-07`, `AC-08`, `AC-10`, `AC-11`
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_telemetry_adapters.py` (OTel & Sentry sections) covering: (1) `ScrubbingSpanProcessor` stripping secrets, `<untrusted_context_*>`, and `internal_policy` attributes from spans before export (`InMemorySpanExporter`), and dropping/marking span scrubbed + incrementing `clausecheck_telemetry_scrubber_dropped_total{channel="otel"}` if scrubbing raises; (2) all 7 OTel/Prometheus metrics (`InMemoryMetricReader` + Prometheus text exposition) enforcing bounded label allowlists and rejecting/stripping `tenant_id`, raw IP, UUID, or file paths; (3) OTLP exporter targeting closed local port (`127.0.0.1:59999`) completing `flush()`/`shutdown()` fail-open within timeout; (4) `SentryTelemetryAdapter` hardcoding `send_default_pii=False` and `include_local_variables=False`, scrubbing request bodies, `X-API-Key`/`Authorization`/`Cookie` headers, and source secrets in `before_send` / `before_send_transaction` (using mock transport), and returning `None` fail-closed if scrubber fails.
    - **GREEN:** Implement `src/infrastructure/observability/otel.py` and `src/infrastructure/observability/sentry.py` using isolated `TracerProvider`/`MeterProvider`/`CollectorRegistry` and isolated `sentry_sdk.Client`.
    - **REFACTOR:** Ensure clean `shutdown()` without global OTel/Sentry state pollution across tests.
  - **Verification:** `uv run pytest tests/unit/test_telemetry_adapters.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Implement dual-mode opt-in `llm_tracing.py` (`none | langfuse | langsmith` with fail-closed scrubbing) and 3-mode `.env` `CompositeTelemetryAdapter` / `build_telemetry_adapter` factory
  - **Files:** `src/infrastructure/observability/llm_tracing.py`, `src/infrastructure/observability/composite.py`, `src/infrastructure/observability/__init__.py`, `tests/unit/test_telemetry_adapters.py`
  - **Covers:** `[REQ-02]`, `[REQ-04]`, `[REQ-05]`, `[REQ-12]`, `AC-02`, `AC-06`, `AC-07`, `AC-08`, `AC-12`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_telemetry_adapters.py` covering: (1) `OBSERVABILITY_LLM_BACKEND="none"` returning `()` with zero Langfuse/LangSmith initialization; (2) `"langfuse"` and `"langsmith"` wrapped by `ScrubbingLLMCallbackHandler` stripping `<untrusted_context_*>`, `<scanned_code_*>`, `NormativeChunk.content`, and secrets before delegating to mocked backend callbacks, and dropping fail-closed + incrementing `scrubber_dropped` on scrubber exception while failing open on callback export error; (3) `build_telemetry_adapter` routing Mode 0 (zero outbound network sockets + active `SecurityAuditEmitter`), Mode 1 (loopback OTLP/Langfuse), Mode 2 (cloud TLS), and hybrid combinations (`CompositeTelemetryAdapter`) from `.env` settings alone; and (4) `active_trace_id` propagating from OTel spans into `SecurityAuditEvent.trace_id`.
    - **GREEN:** Implement `src/infrastructure/observability/llm_tracing.py`, `src/infrastructure/observability/composite.py`, and package exports in `src/infrastructure/observability/__init__.py`.
    - **REFACTOR:** Verify zero exceptions leak from `CompositeTelemetryAdapter` methods under simulated exporter crashes.
  - **Verification:** `uv run pytest tests/unit/test_telemetry_adapters.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-09:** Instrument `LangGraphAuditEngine` and LLM auditor adapters with `TelemetryPort` stage spans, histograms, token usage, scrubbed LLM callbacks, and security events
  - **Files:** `src/infrastructure/audit/graph.py`, `src/infrastructure/llm/gemini_auditor.py`, `src/infrastructure/llm/ollama_auditor.py`, `src/infrastructure/llm/groq_auditor.py`, `tests/unit/test_langgraph_audit_engine.py`, `tests/unit/test_compliance_auditor_llms.py`
  - **Covers:** `[REQ-08]`, `[REQ-09]`, `[REQ-12]`, `[REQ-13]`, `AC-08`, `AC-09`, `AC-12`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_langgraph_audit_engine.py` and `tests/unit/test_compliance_auditor_llms.py` with a recording `TelemetryPort` fake verifying: (1) `LangGraphAuditEngine.run_audit` emits root span `clausecheck.audit.request` and stage spans/durations (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`), preserving `€0` short-circuit (zero DB/embedding/LLM calls when `requires_llm_audit=False`); (2) `prompt_injection` and `citation_quarantined` emit both `record_security_event` and `emit_security_audit`; (3) `get_llm_callbacks()` is forwarded via `ainvoke(..., config={"callbacks": ...})` when non-empty; and (4) LLM adapters expose `provider_name`, `model_name`, and last-call token usage without breaking `ComplianceAuditorLLM` protocol or secret redaction.
    - **GREEN:** Update `src/infrastructure/llm/gemini_auditor.py`, `ollama_auditor.py`, `groq_auditor.py`, and `src/infrastructure/audit/graph.py`.
    - **REFACTOR:** Keep span attributes strictly structural (`file_count`, `signal_count`, `rrf_candidates`, `selected_chunks`, `retry_count`) with zero raw code or chunk text.
  - **Verification:** `uv run pytest tests/unit/test_langgraph_audit_engine.py tests/unit/test_compliance_auditor_llms.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-10:** Instrument FastAPI `app.py` (startup `admin.*`, `401`/`403`/`422`/`429`/`502`/`503` audit+metrics+Sentry, bearer-protected `/metrics`, `_lifespan` flush/shutdown) and CLIs (`cli/audit.py`, `cli/ingest.py`)
  - **Files:** `src/infrastructure/entrypoints/api/app.py`, `src/infrastructure/entrypoints/cli/audit.py`, `src/infrastructure/entrypoints/cli/ingest.py`, `tests/unit/test_audit_api.py`, `tests/unit/test_audit_api_security.py`, `tests/unit/test_cli_entrypoints.py`
  - **Covers:** `[REQ-07]`, `[REQ-09]`, `[REQ-10]`, `[REQ-11]`, `[REQ-13]`, `AC-02`, `AC-09`, `AC-10`, `AC-11`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_audit_api.py`, `tests/unit/test_audit_api_security.py`, and `tests/unit/test_cli_entrypoints.py` verifying: (1) startup emits `admin.auth.keys_loaded` (with key count + digest, zero raw keys) and `admin.security.config_downgrade` in dev/unauth/unhashed-prod modes; (2) `401`, `403`, `422`, `429`, `502`, `503` handlers emit `SecurityAuditEvent`, `record_http_error`, `record_security_event`, and `capture_exception` on `502`/`503`; (3) `GET /metrics` returns `404` when disabled, `401` on missing/wrong bearer token in `production`, and `200` Prometheus payload on valid constant-time bearer match; (4) `_lifespan` calls `flush()` and `shutdown()`; (5) `cli/ingest.py` emits `admin.corpus.ingested` and `cli/audit.py` passes `surface="cli"` + records `ast_dos` warnings while keeping `stdout` strictly valid JSON (`stderr` for audit trail).
    - **GREEN:** Instrument `src/infrastructure/entrypoints/api/app.py`, `src/infrastructure/entrypoints/cli/audit.py`, and `src/infrastructure/entrypoints/cli/ingest.py`.
    - **REFACTOR:** Avoid leaking internal exception strings or raw `tenant_id` values into HTTP metrics or error responses.
  - **Verification:** `uv run pytest tests/unit/test_audit_api.py tests/unit/test_audit_api_security.py tests/unit/test_cli_entrypoints.py`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-11:** Add optional `observability` Docker Compose profile (`127.0.0.1`-only, `json-file` log rotation `10m`/`5`), `deploy/observability/*.yaml`, offline `.local/` dependency inventory generator (`scripts/generate_dependency_inventory.py`), and mark `ADR-0006` Accepted
  - **Files:** `docker-compose.yml`, `deploy/observability/otel-collector-config.yaml`, `deploy/observability/tempo.yaml`, `deploy/observability/prometheus.yml`, `deploy/observability/loki-config.yaml`, `deploy/observability/grafana-datasources.yaml`, `scripts/generate_dependency_inventory.py`, `docs/adr/0000-index.md`, `docs/adr/0006-privacy-preserving-observability.md`, `tests/unit/test_observability_infra_and_inventory.py`
  - **Covers:** `[REQ-15]`, `[REQ-16]`, `AC-03`, `AC-13`
  - **TDD Steps:**
    - **RED:** Extend `tests/unit/test_observability_infra_and_inventory.py` asserting: (1) `docker-compose.yml` defines `logging` (`driver: json-file`, `max-size: "10m"`, `max-file: "5"`) on all services; (2) all `observability` services declare `profiles: ["observability"]` (so `postgres` starts alone by default) and every published host port begins with `127.0.0.1:`; (3) `deploy/observability/*.yaml` files parse cleanly via `yaml.safe_load` and configure `trace_id` correlation across Tempo, Prometheus, and Loki in Grafana; and (4) `scripts/generate_dependency_inventory.py` runs offline (zero `shell=True`), classifies direct vs. transitive packages from `pyproject.toml` + `uv.lock`, includes CVE remediation commands, and writes `.local/dependency-inventory.md` and `.local/dependency-inventory.json`.
    - **GREEN:** Update `docker-compose.yml`, create `deploy/observability/*.yaml`, implement `scripts/generate_dependency_inventory.py`, execute it locally to verify `.local/` output remains ignored by `git status`, and update `ADR-0006` status to `Accepted` in `docs/adr/0000-index.md` and `docs/adr/0006-privacy-preserving-observability.md`.
    - **REFACTOR:** Validate Compose YAML structure and confirm `git status --short` shows zero `.local/` or `logs/` entries.
  - **Verification:** `uv run pytest tests/unit/test_observability_infra_and_inventory.py`; `uv run python scripts/generate_dependency_inventory.py`; `uv run ruff check .`

---

## Phase 4: Integration & Per-Surface E2E Verification (`tests/integration/`, `tests/e2e/`)

- [x] **TASK-12:** Add integration test suite verifying FastAPI + `LangGraphAuditEngine` + CLI spans, low-cardinality metrics, `/metrics` auth gating, `trace_id` correlation, and zero secret/code/policy leaks
  - **Files:** `tests/integration/test_observability_pipeline_integration.py`
  - **Covers:** `[REQ-04]`, `[REQ-07]`, `[REQ-08]`, `[REQ-09]`, `[REQ-10]`, `[REQ-13]`, `AC-03`, `AC-06`, `AC-09`, `AC-10`
  - **TDD Steps:**
    - **RED:** Write `tests/integration/test_observability_pipeline_integration.py` using FastAPI `TestClient` + `LangGraphAuditEngine` + OTel `InMemorySpanExporter` / `InMemoryMetricReader` + captured `SecurityAuditEmitter` stream verifying: (1) full audit flow emits all 5 expected spans and stage histograms with `trace_id` matching `SecurityAuditEvent.trace_id`; (2) `401`, `403`, `429`, `502` responses emit unsampled audit records and low-cardinality counters; (3) `/metrics` bearer gating works end-to-end and exports zero `tenant_id`/IP/UUID labels; (4) injected secrets, `<untrusted_context_*>`, `<scanned_code_*>`, and `internal_policy` text never appear in spans, metrics, logs, or audit records; and (5) `run_ingest_cli` emits `admin.corpus.ingested` to `stderr` while keeping `stdout` pure JSON.
    - **GREEN:** Run and resolve any integration wiring discrepancies discovered across `app.py`, `graph.py`, `cli/`, and `observability/`.
    - **REFACTOR:** Keep fixtures deterministic, isolated per test, and free of global OTel leakage.
  - **Verification:** `uv run pytest tests/integration/test_observability_pipeline_integration.py -v`

- [x] **TASK-13:** Add per-surface `@pytest.mark.e2e` observability suite covering FastAPI HTTP + `/metrics` + live PostgreSQL/`pgvector` + real `uv run` CLI (`audit` & `ingest`) subprocesses
  - **Files:** `tests/e2e/test_observability_e2e.py`
  - **Covers:** `[REQ-02]`, `[REQ-05]`, `[REQ-07]`, `[REQ-10]`, `[REQ-13]`, `[REQ-14]`, `AC-02`, `AC-08`, `AC-09`, `AC-10`, `AC-14`
  - **TDD Steps:**
    - **RED:** Write `tests/e2e/test_observability_e2e.py` marked `@pytest.mark.e2e` wiring real PostgreSQL/`pgvector`, real FastAPI app, and real `uv run` subprocesses (`cli.ingest` and `cli.audit`) covering: (1) **Mode 0 offline verification** — zero outbound telemetry connections while emitting local `clausecheck.security.audit` records on `stderr` and clean JSON on `stdout`; (2) **Fail-open unreachable collector** — `OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:59999"` does not block or fail `POST /api/v1/audit` or `cli.audit`; (3) **Mandatory security assertions** — zero `.env`/API-key/DB-URI/source-code/`internal_policy` leakage in `stdout`/`stderr`/HTTP/`/metrics` responses, strict `401`/`403` tenant isolation, and bearer-gated `GET /metrics`; and (4) **Deterministic `finally` cleanup** (`TRUNCATE TABLE normative_chunks` + `await db_manager.dispose()`).
    - **GREEN:** Run the E2E suite against local PostgreSQL/`pgvector` (using `pytest.skip` strictly if external DB/provider is unavailable) and execute full static/AppSec gates (`bandit`, `pip-audit`, `ruff`, `mypy`).
    - **REFACTOR:** Verify clean working tree of temporary artifacts (`.local/`, `logs/` ignored by Git).
  - **Verification:** `uv run pytest tests/e2e/test_observability_e2e.py -m e2e -v`; `uv run bandit -c pyproject.toml -r src -ll`; `uv run pip-audit --strict --skip-editable`
