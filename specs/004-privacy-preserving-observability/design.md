# Technical Design: Privacy-Preserving Observability, Security Audit Trail & Intrusion Alerting (`004-privacy-preserving-observability`)

## Binding Architectural Constraints
This design conforms strictly to:
- `specs/004-privacy-preserving-observability/spec.md` (`[REQ-01]`–`[REQ-16]`)
- `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal boundaries & AST-enforced domain purity — zero SDK or I/O imports in `src/domain/`, and `src/application/` depends exclusively on `src/domain/`)
- `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-cost `€0` AST pre-filter short-circuiting & immutable `needs_human_review`)
- `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` (Random-nonce XML untrusted context isolation & fail-closed citation grounding)
- `docs/adr/0006-privacy-preserving-observability.md` (Four-pillar observability, 3-mode `.env` operating model, unified fail-closed scrubbing, low-cardinality metrics & security audit catalog — transitioning `Proposed -> Accepted` during `sdd-apply`)
- `docs/security/threat-model.md` (`TB-6`, `T-06`, `T-09`)

---

## 1. Architecture Layer Mapping

### Modified Files (Sprint 4 Implementation)
| Layer / Area | Path | Responsibility / Change |
| :--- | :--- | :--- |
| Config / Deps | `pyproject.toml` & `uv.lock` | Pin minimal observability SDKs (`opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-exporter-otlp-proto-http`, `prometheus-client`, `sentry-sdk`, `langfuse`, `langsmith`) and verify with `uv lock --check` + `uv run pip-audit --strict --skip-editable`. |
| Git & Container Hygiene | `.gitignore` & `.dockerignore` | Exclude `.local/` and `logs/` from Git tracking and Docker build contexts. |
| Env Template | `.env.example` | Document Sprint 4 `ObservabilitySettings` environment variables with safe Mode 0 defaults (zero real secrets). |
| Local Infra | `docker-compose.yml` | Add bounded Docker log rotation (`logging: driver: json-file`, `max-size: "10m"`, `max-file: "5"`) to `postgres` and add optional `profiles: ["observability"]` stack (`otel-collector`, `tempo`, `prometheus`, `loki`, `grafana`) bound strictly to `127.0.0.1`. |
| Domain | `src/domain/exceptions.py` | Add `ObservabilityConfigError(DomainError)`. |
| Domain Exports | `src/domain/ports/__init__.py` | Re-export `TelemetryPort`, `TelemetrySpanHandle`, `SecurityAuditEvent`, and telemetry literal types. |
| Domain Port | `src/domain/ports/audit_engine.py` | Add backward-compatible keyword parameter `surface: TelemetrySurface = "api"` to `AuditEngine.run_audit(...)`. |
| Application DTO | `src/application/dtos/audit.py` | Add `surface: TelemetrySurface = "api"` to `RunComplianceAuditRequest`. |
| Application Use Case | `src/application/use_cases/run_compliance_audit.py` | Forward `surface=request.surface` to `self._audit_engine.run_audit(...)`. |
| Config | `src/infrastructure/config.py` | Generalize `validate_http_base_url(..., error_cls=..., require_tls_for_non_loopback=False)` and add `ObservabilitySettings`. |
| Logging | `src/infrastructure/logging.py` | Unify `redact_sensitive_text()` and `LogRedactionFilter` with `scrubber.scrub_text()` (covering JSON-quoted secrets, DSNs, provider prefixes, and `<untrusted_context_*>`/`<scanned_code_*>` XML blocks), plus optional active `trace_id` field in `JsonLogFormatter`. |
| Observability Exports | `src/infrastructure/observability/__init__.py` | Export `NoOpTelemetryAdapter`, `CompositeTelemetryAdapter`, `build_telemetry_adapter`, `SecurityAuditEmitter`, `OTelTelemetryAdapter`, `SentryTelemetryAdapter`, and scrubbing utilities. |
| Metrics Registry | `src/infrastructure/observability/metrics.py` | Retain all 7 Sprint 3 counters in `SecurityMetricsRegistry` and add Sprint 4 counters (`tenant_403_total`, `auth_store_503_total`, `allowlist_422_total`, `ast_dos_total`, `ssrf_blocked_total`, `admin_change_total`, `telemetry_scrubber_dropped_total`). |
| Audit Engine | `src/infrastructure/audit/graph.py` | Accept optional `telemetry: TelemetryPort | None = None`; instrument request + 5 stages (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`) with spans and histograms; inject scrubbed `get_llm_callbacks()` via LangGraph `config={"callbacks": ...}`; record LLM token usage and security events (`prompt_injection`, `citation_quarantined`, `short_circuit`). |
| LLM Adapters | `src/infrastructure/llm/gemini_auditor.py`, `ollama_auditor.py`, `groq_auditor.py` | Expose read-only `provider_name` / `model_name` properties and optional last-call token usage snapshot `(input_tokens, output_tokens)` without altering `ComplianceAuditorLLM` signatures. |
| FastAPI Entrypoint | `src/infrastructure/entrypoints/api/app.py` | Inject optional `telemetry` & `observability_settings` into `create_app()`; emit startup `admin.auth.keys_loaded` and `admin.security.config_downgrade`; wire `SecurityAuditEvent`, `record_security_event`, `record_http_error`, and Sentry exception capture into `401`/`403`/`422`/`429`/`502`/`503` handlers; register optional bearer-protected `GET /metrics`; call `flush()`/`shutdown()` in `_lifespan`. |
| CLI Entrypoints | `src/infrastructure/entrypoints/cli/audit.py` & `ingest.py` | Wire `TelemetryPort` (`surface="cli"`, `SECURITY_AUDIT_STREAM=stderr`), emit `admin.corpus.ingested` on ingest, record `ast_dos` scan warnings, flush/shutdown in `finally`, and preserve pure JSON on `stdout`. |
| Docs / ADR | `docs/adr/0000-index.md` & `docs/adr/0006-privacy-preserving-observability.md` | Mark `ADR-0006` status `Accepted` once Sprint 4 implementation passes verification. |
| Purity Tests | `tests/unit/test_domain_purity.py` | Add `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, and `prometheus_client` to `FORBIDDEN_DOMAIN_IMPORTS`, and assert `NoOpTelemetryAdapter` does not exist anywhere under `src/domain/`. |

### New Files (Sprint 4 Implementation)
| Layer / Area | Path | Responsibility |
| :--- | :--- | :--- |
| Domain Port & DTOs | `src/domain/ports/telemetry.py` | Pure `TelemetryPort`, `TelemetrySpanHandle`, `SecurityAuditEvent`, and bounded `Literal` enums (zero SDK or I/O imports). |
| Privacy Scrubber | `src/infrastructure/observability/scrubber.py` | Canonical recursive key/regex/XML/policy scrubber, structural metadata summarizer, `safe_scrub()` fail-closed gate, and `HMAC-SHA256` pseudonymization helper. |
| Mode 0 Adapter | `src/infrastructure/observability/noop.py` | `NoOpSpanHandle` and `NoOpTelemetryAdapter` (zero outbound network sockets; optional `SecurityMetricsRegistry` synchronization). |
| Security Audit Emitter | `src/infrastructure/observability/security_audit.py` | Unsampled JSON audit logger (`clausecheck.security.audit`) routing to `stderr`/`stdout` and optional bounded rotating file strictly inside `logs/`. |
| OTel Adapter | `src/infrastructure/observability/otel.py` | Isolated `TracerProvider`/`MeterProvider`, `ScrubbingSpanProcessor`, `_OTelSpanHandle`, OTLP/HTTP batch exporter with bounded timeouts, 7 low-cardinality metrics, and optional `prometheus-client` exposition helper. |
| Sentry Adapter | `src/infrastructure/observability/sentry.py` | Isolated hardened `sentry_sdk.Client` (`send_default_pii=False`, `include_local_variables=False`), scrubbed `before_send` / `before_send_transaction` with fail-closed drop. |
| LLM Tracing Adapter | `src/infrastructure/observability/llm_tracing.py` | Dual-mode opt-in Langfuse / scrubbed LangSmith callback wrapper (`OBSERVABILITY_LLM_BACKEND=none|langfuse|langsmith`) enforcing fail-closed payload scrubbing and fail-open dispatch. |
| Composite Factory | `src/infrastructure/observability/composite.py` | `CompositeTelemetryAdapter` and `build_telemetry_adapter(ObservabilitySettings, SecuritySettings, ...)` implementing the single-adapter 3-mode `.env` operating model. |
| Local Observability Configs | `deploy/observability/otel-collector-config.yaml`, `tempo.yaml`, `prometheus.yml`, `loki-config.yaml`, `grafana-datasources.yaml` | Local Mode 1 configs for `docker-compose.yml --profile observability` enabling `trace_id` correlation across Tempo, Prometheus, and Loki in Grafana. |
| Supply-Chain Script | `scripts/generate_dependency_inventory.py` | Offline local dependency inventory generator writing direct vs. transitive packages and CVE remediation guidance to `.local/dependency-inventory.md` and `.local/dependency-inventory.json`. |
| Unit Tests | `tests/unit/test_observability_config.py`, `test_observability_scrubber.py`, `test_security_audit_events.py`, `test_telemetry_adapters.py`, `test_observability_infra_and_inventory.py` | Exhaustive unit verification of settings, scrubbing, fail-closed drops, HMAC isolation, Mode 0/1/2 routing, Sentry flags, LLM callback scrubbing, Compose YAML bounds, and inventory generation. |
| Integration Tests | `tests/integration/test_observability_pipeline_integration.py` | FastAPI `TestClient` + `LangGraphAuditEngine` + CLI integration with OTel `InMemorySpanExporter` / `InMemoryMetricReader` and captured audit stream verifying spans, metrics, `/metrics` auth, and zero leaks. |
| E2E Tests | `tests/e2e/test_observability_e2e.py` | `@pytest.mark.e2e` tests wiring live PostgreSQL/`pgvector`, FastAPI, LangGraph, and real `uv run` CLI subprocesses with security assertions and `finally` cleanup (`TRUNCATE` + `dispose()`). |

---

## 2. Domain Models, Value Objects & Pure Exceptions

### 2.1 Domain Exception (`src/domain/exceptions.py`)
```python
class ObservabilityConfigError(DomainError):
    """Raised when observability settings violate TLS, SSRF, HMAC, or auth invariants."""
```

### 2.2 Pure Telemetry Types & Audit Event DTO (`src/domain/ports/telemetry.py`)
Only Python standard library (`collections.abc`, `contextlib`, `datetime`, `typing`, `uuid`) and pure `pydantic` are permitted—zero `os`, `sys`, `pathlib`, `opentelemetry`, `sentry_sdk`, `langfuse`, `langsmith`, or `prometheus_client` imports.

```python
TelemetrySurface = Literal["api", "cli", "mcp", "db", "config"]
AuditEventSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
AuditEventOutcome = Literal["SUCCESS", "DENIED", "BLOCKED", "FAILED"]
PipelineStage = Literal[
    "prefilter",
    "rag_retrieve",
    "xref_resolve",
    "llm_audit",
    "citation_verify",
]
SecurityEventType = Literal[
    "auth_401",
    "auth_store_503",
    "tenant_403",
    "allowlist_422",
    "rate_limit_429",
    "ssrf_blocked",
    "ast_dos",
    "prompt_injection",
    "citation_quarantined",
    "admin_change",
]
ScrubberChannel = Literal["otel", "sentry", "siem", "llm", "log"]
TokenType = Literal["input", "output"]
AttributePrimitive = str | int | float | bool
```

```python
class SecurityAuditEvent(BaseModel):
    """Pure unsampled security and administrative audit record schema (ADR-0006)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: str = Field(min_length=3, max_length=128)
    severity: AuditEventSeverity
    surface: TelemetrySurface
    actor_hash: str = Field(default="system", min_length=1, max_length=128)
    tenant_hash: str = Field(default="global", min_length=1, max_length=128)
    source_ip_hash: str = Field(default="local", min_length=1, max_length=128)
    target_resource: str = Field(min_length=1, max_length=256)
    outcome: AuditEventOutcome
    trace_id: str | None = Field(default=None, max_length=64)
    metadata: dict[str, AttributePrimitive] = Field(default_factory=dict)

    @field_validator("timestamp_utc")
    @classmethod
    def _ensure_utc_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("event_type", "target_resource")
    @classmethod
    def _strip_and_require_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("SecurityAuditEvent string identifiers must not be blank.")
        return cleaned
```

---

## 3. Ports (Interfaces)

### 3.1 `TelemetrySpanHandle` and `TelemetryPort` (`src/domain/ports/telemetry.py`)
```python
@runtime_checkable
class TelemetrySpanHandle(Protocol):
    """Minimal span handle exposed across hexagonal boundaries without SDK types."""

    def set_attribute(self, key: str, value: AttributePrimitive) -> None:
        """Attach a scrubbed primitive attribute to the active span."""
        ...

    def record_exception(self, exc: BaseException) -> None:
        """Record sanitized exception metadata on the active span."""
        ...


@runtime_checkable
class TelemetryPort(Protocol):
    """Pure domain port abstracting traces, low-cardinality metrics, audit logs, and APM."""

    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> AbstractContextManager[TelemetrySpanHandle]:
        """Start an isolated tracing span context for an audit request or pipeline stage."""
        ...

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        """Record overall audit latency and outcome counter."""
        ...

    def record_stage_duration(
        self,
        *,
        stage: PipelineStage,
        duration_seconds: float,
    ) -> None:
        """Record latency for one compliance audit pipeline stage."""
        ...

    def record_http_error(
        self,
        *,
        status_code: int,
        error_code: str,
    ) -> None:
        """Record an HTTP 4xx/5xx error metric using bounded status_class and error_code."""
        ...

    def record_security_event(
        self,
        *,
        event_type: SecurityEventType,
        amount: int = 1,
    ) -> None:
        """Increment bounded security counter and mirror to SecurityMetricsRegistry."""
        ...

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        """Emit an unsampled, scrubbed security or administrative audit JSON record."""
        ...

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """Record bounded LLM token usage counters."""
        ...

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """Forward a scrubbed operational/upstream exception to error alerting."""
        ...

    def get_llm_callbacks(self) -> Sequence[object]:
        """Return scrubbed LLM callback objects (empty sequence when LLM tracing is disabled)."""
        ...

    def flush(self) -> None:
        """Flush buffered telemetry best-effort without blocking caller completion."""
        ...

    def shutdown(self) -> None:
        """Flush and release underlying exporter threads/clients cleanly."""
        ...
```

### 3.2 Backward-Compatible Surface Propagation (`AuditEngine`)
- `src/domain/ports/audit_engine.py`:
  ```python
  async def run_audit(
      self,
      *,
      tenant_id: str,
      audit_date: date,
      assessment: PrefilterAssessment,
      code_excerpts: Sequence[tuple[str, str]] = (),
      force_llm_audit: bool = False,
      surface: TelemetrySurface = "api",
  ) -> AuditReport:
      ...
  ```
- `src/application/dtos/audit.py`: `RunComplianceAuditRequest` adds `surface: TelemetrySurface = "api"`.
- `src/application/use_cases/run_compliance_audit.py`: forwards `surface=request.surface` to `self._audit_engine.run_audit(...)`.

---

## 4. Infrastructure, External & Operational Contracts

### 4.1 `ObservabilitySettings` & URL/TLS/HMAC Validation (`src/infrastructure/config.py`)
Generalize `validate_http_base_url` while keeping its existing default signature intact:
```python
def validate_http_base_url(
    value: str,
    *,
    setting_name: str = "ollama_base_url",
    error_cls: type[DomainError] = LLMProviderError,
    require_tls_for_non_loopback: bool = False,
) -> str:
```
- Valid hostname check: `parsed.scheme.lower() in {"http", "https"}` and non-empty `parsed.hostname`.
- Loopback hostnames permitted for `http://` even in `production`: `{"localhost", "127.0.0.1", "::1"}`.
- If `require_tls_for_non_loopback=True` and `parsed.scheme.lower() == "http"` and `parsed.hostname.lower() not in _LOOPBACK_HOSTS`, raise `error_cls(...)`.

`ObservabilitySettings(BaseSettings)` fields and startup rules:
- `observability_hash_tenant_id: bool = False`
- `observability_hmac_key: SecretStr | None = None`
- `otel_exporter_otlp_endpoint: str | None = None`
- `otel_service_name: str = "clausecheck"`
- `otel_export_timeout_seconds: float = Field(default=2.0, gt=0.0, le=10.0)`
- `observability_metrics_enabled: bool = False`
- `observability_metrics_token: SecretStr | None = None`
- `sentry_dsn: SecretStr | None = None`
- `sentry_traces_sample_rate: float = Field(default=0.0, ge=0.0, le=1.0)`
- `observability_llm_backend: Literal["none", "langfuse", "langsmith"] = "none"`
- `langfuse_host: str | None = None`
- `langfuse_public_key: str | None = None`
- `langfuse_secret_key: SecretStr | None = None`
- `langsmith_api_key: SecretStr | None = None`
- `langsmith_project: str = "clausecheck"`
- `security_audit_stream: Literal["stderr", "stdout"] = "stderr"`
- `security_audit_log_file: str | None = None`

Validation method `validate_for_environment(environment: Literal["production", "development"]) -> None` (called by `build_telemetry_adapter` and `create_app`):
1. If `observability_hash_tenant_id=True` and (`observability_hmac_key is None` or blank): raise `ObservabilityConfigError`.
2. Empty/whitespace optional URL/DSN strings normalize to `None`.
3. Non-empty `otel_exporter_otlp_endpoint` and `langfuse_host` validate with `validate_http_base_url(..., error_cls=ObservabilityConfigError, require_tls_for_non_loopback=(environment == "production"))`.
4. Non-empty `sentry_dsn` validates with `validate_http_base_url(..., error_cls=ObservabilityConfigError, require_tls_for_non_loopback=(environment == "production"))` (requiring `https://` for remote DSNs in `production`).
5. If `observability_llm_backend == "langfuse"`: require non-empty `langfuse_host`, `langfuse_public_key`, and `langfuse_secret_key`; if `"langsmith"`: require non-empty `langsmith_api_key`.
6. If `observability_metrics_enabled=True` and `environment == "production"`: require non-empty `observability_metrics_token`.
7. If `security_audit_log_file` is set: reject absolute paths, drive letters, `..` traversal, or paths outside `logs/`.

### 4.2 Unified Privacy Scrubber & `logging.py` Integration (`scrubber.py` + `logging.py`)
`src/infrastructure/observability/scrubber.py` exposes:
- `SENSITIVE_KEY_TOKENS: frozenset[str]` (`"api_key"`, `"api_token"`, `"secret"`, `"token"`, `"password"`, `"passwd"`, `"authorization"`, `"x-api-key"`, `"cookie"`, `"set-cookie"`, `"dsn"`, `"database_url"`, `"hmac_key"`, `"audit_api_keys_json"`, `"sentry_dsn"`).
- `STRIPPED_PAYLOAD_KEYS: frozenset[str]` (`"code_excerpts"`, `"inline_payload"`, `"readme_excerpt"`, `"manifest_free_text"`, `"module_docstrings"`, `"untrusted_context"`, `"chunk_content"`, `"normative_content"`, `"raw_prompt"`, `"body"`).
- `scrub_text(text: str) -> str`:
  1. Neutralize `<untrusted_context_[^>]*>.*?</untrusted_context_[^>]*>` and `<scanned_code_[^>]*>.*?</scanned_code_[^>]*>` (case-insensitive, `re.DOTALL`) into `[STRIPPED_XML_BLOCK bytes=<len> sha256=<12hex>]`.
  2. Redact JSON-quoted secrets (`"(?:[A-Za-z0-9_.-]*(?:api_key|api_token|secret|password|token|dsn|authorization|x-api-key|hmac_key))"\s*:\s*"([^"]+)"` -> preserves key, replaces value with `"[REDACTED]"`).
  3. Redact unquoted `KEY=val` / `KEY: val` (`GOOGLE_API_KEY`, `GROQ_API_KEY`, `SENTRY_DSN`, `LANGSMITH_API_KEY`, `LANGFUSE_SECRET_KEY`, `OBSERVABILITY_HMAC_KEY`, `AUDIT_API_KEYS_JSON`, `OBSERVABILITY_METRICS_TOKEN`, generic `*_API_KEY`/`*_SECRET`/`*_TOKEN`/`*_PASSWORD`).
  4. Redact `Bearer <tok>`, `X-API-Key: <tok>`, provider token prefixes (`AIza...`, `gsk_...`, `sk-...`, `sk-lf-...`, `lsv2_...`), and credentialed URLs (`postgresql+asyncpg://user:pass@host`, `https://pubkey@sentry.io/...`).
- `scrub_value(value: Any, *, key_hint: str | None = None, _depth: int = 0) -> Any`:
  - Max depth guard (`_depth >= 12` -> `"[TRUNCATED_DEPTH]"`).
  - If `key_hint` matches `STRIPPED_PAYLOAD_KEYS` -> `summarize_stripped_payload(value)` (`{"stripped": True, "payload_bytes": ..., "item_count": ..., "sha256": ...}`).
  - If `key_hint` matches `SENSITIVE_KEY_TOKENS` -> `"[REDACTED]"`.
  - Recurses `dict`, `list`, `tuple`, `set`, and falls back to `scrub_text(str(value))` for unknown objects.
- `safe_scrub(fn, payload, *, channel: ScrubberChannel, on_drop: Callable[[ScrubberChannel], None]) -> tuple[bool, Any]`:
  - Executes `fn(payload)` inside `try/except Exception`; on failure, invokes `on_drop(channel)` and returns `(False, None)` so the caller drops the outbound telemetry item **fail-closed**.
- `pseudonymize_identifier(raw_value: str | None, *, hmac_key: SecretStr | None, fallback: str) -> str`:
  - If `raw_value` is `None`/blank -> `fallback`.
  - If `hmac_key` is provided -> `hmac.new(key_bytes, raw_value.encode("utf-8"), hashlib.sha256).hexdigest()[:24]`.
  - Otherwise (when `OBSERVABILITY_HASH_TENANT_ID=false` in dev) -> returns `"dev:" + hashlib.sha256(...).hexdigest()[:12]` or sanitized identifier without secrets.
- **`src/infrastructure/logging.py` integration:**
  - `redact_sensitive_text(text: str)` delegates directly to `scrubber.scrub_text(text)`.
  - `JsonLogFormatter` preserves exact existing keys (`timestamp`, `level`, `logger`, `message`) and appends `"trace_id"` only when an active OTel span trace ID is present.

### 4.3 Four-Pillar Adapters & 3-Mode Composition (`src/infrastructure/observability/`)
1. **`NoOpTelemetryAdapter` (`noop.py`):**
   - Zero network I/O; optionally mirrors `record_security_event` and `record_audit_request` counters into `SecurityMetricsRegistry` for Sprint 3 unit compatibility.
2. **`SecurityAuditEmitter` (`security_audit.py`):**
   - Always constructed and active even in Mode 0 (unless explicitly disabled in an isolated test via injection).
   - Formats `SecurityAuditEvent` via `safe_scrub(..., channel="siem")` and writes single-line JSON (`{"logger": "clausecheck.security.audit", ...}`) to `sys.stderr` (default) or `sys.stdout`, plus optional `RotatingFileHandler` (`maxBytes=10*1024*1024`, `backupCount=5`) strictly inside `logs/`.
   - Never raises into caller (`try/except` fail-open on stream I/O; fail-closed on scrubber error).
3. **`OTelTelemetryAdapter` & `ScrubbingSpanProcessor` (`otel.py`):**
   - Isolated `TracerProvider` and `MeterProvider` instances (not mutating global OTel providers unless requested, ensuring deterministic test isolation).
   - `ScrubbingSpanProcessor` scrubs attributes on `on_start` and enforces a fail-closed check on `on_end` (if scrubbing raises, clears attributes/marks span dropped and increments `clausecheck_telemetry_scrubber_dropped_total{channel="otel"}` before `BatchSpanProcessor`).
   - OTLP HTTP exporters (`OTLPSpanExporter`, `OTLPMetricExporter`) configured with `timeout=settings.otel_export_timeout_seconds`, bounded batch queue (`max_queue_size=512`, `max_export_batch_size=128`), and `flush()`/`shutdown()` bounded to `<= 1.0s`.
   - When `OBSERVABILITY_METRICS_ENABLED=true`, attaches `prometheus_client.CollectorRegistry` + `PrometheusMetricReader` (or direct `prometheus_client` wrapper synced with OTel instruments) emitting only the 7 low-cardinality metrics with allowlisted label keys (`surface`, `short_circuited`, `grounding_status`, `stage`, `status_class`, `error_code`, `event_type`, `channel`, `provider`, `model`, `token_type`).
4. **`SentryTelemetryAdapter` (`sentry.py`):**
   - Uses an isolated `sentry_sdk.Client` (bound to an isolated `sentry_sdk.Scope` during `capture_exception`) with **hardcoded** `send_default_pii=False`, `include_local_variables=False`, `max_breadcrumbs=20`, and `traces_sample_rate=settings.sentry_traces_sample_rate`.
   - `before_send` and `before_send_transaction` invoke `safe_scrub(..., channel="sentry")`, removing `request.data`, `request.cookies`, and sensitive headers (`X-API-Key`, `Authorization`, `Cookie`); returns `None` on scrubber failure.
5. **`llm_tracing.py`:**
   - `ScrubbingLLMCallbackHandler` implements LangChain `BaseCallbackHandler` (`on_llm_start`, `on_llm_end`, `on_chain_start`, `on_chain_end`, `on_llm_error`) by deep-scrubbing serialized inputs/outputs/prompts with `safe_scrub(..., channel="llm")` BEFORE forwarding to the configured `langfuse.langchain.CallbackHandler` or `langsmith` tracer.
   - `OBSERVABILITY_LLM_BACKEND="none"` returns `()` without importing or instantiating Langfuse/LangSmith clients.
6. **`CompositeTelemetryAdapter` & `build_telemetry_adapter()` (`composite.py`):**
   - Reads `ObservabilitySettings` + `SecuritySettings.environment`, calls `validate_for_environment(...)`, activates only configured external adapters (`OTel`, `Sentry`, `LLMTracing`), and always wires `SecurityAuditEmitter` + `SecurityMetricsRegistry`.
   - Mode 0 (all external endpoints/DSNs empty, metrics disabled, LLM backend `"none"`) builds `NoOpTelemetryAdapter` for external telemetry wrapped with `SecurityAuditEmitter` (zero outbound sockets).
   - Every adapter method wraps downstream exporter calls in `try/except` (fail-open availability).

### 4.4 Protected `/metrics` Endpoint & Entrypoint Wiring
- **FastAPI (`app.py`):**
  - `create_app(..., telemetry: TelemetryPort | None = None, observability_settings: ObservabilitySettings | None = None)`.
  - At startup, hashes key-store digest (SHA-256 of sorted keys, never raw keys) and emits `admin.auth.keys_loaded`; if `environment == "development"` or `allow_dev_unauthenticated` or (`environment == "production"` and `not observability_hash_tenant_id`), emits `admin.security.config_downgrade`.
  - Auth handlers emit:
    - `503` unconfigured keys -> `auth_store_503` + `admin.auth.store_503` + `record_http_error(503, ...)`
    - `401` invalid key -> `auth_401` + `security.auth.failed` + `record_http_error(401, ...)`
    - `403` tenant mismatch -> `tenant_403` + `security.auth.tenant_mismatch` (HIGH severity) + `record_http_error(403, ...)`
    - `429` rate limit -> `rate_limit_429` + `security.rate_limited`
    - `422` domain/validation -> `allowlist_422` (for tenant/query validation) + `record_http_error(422, ...)`
    - `502`/`503` upstream/DB -> `record_http_error(...)` + `capture_exception(exc)`
  - `GET /metrics` registered **only** if `observability_metrics_enabled=True`:
    - In `production`, requires `Authorization: Bearer <token>` matching `observability_metrics_token` via `hmac.compare_digest` (`401` on mismatch/missing).
    - Returns `Response(content=prometheus_payload, media_type="text/plain; version=0.0.4; charset=utf-8")`.
  - `_lifespan` executes `telemetry.flush()` and `telemetry.shutdown()` on shutdown alongside `db_manager.dispose()`.
- **LangGraph (`graph.py`):**
  - `LangGraphAuditEngine` wraps `run_audit` in span `clausecheck.audit.request` and calls `record_audit_request(surface=..., ...)`.
  - Wraps each stage in `start_span` + `record_stage_duration`: `prefilter` (`_prefilter_gate` + scanner timing if provided), `rag_retrieve` (`_route_and_retrieve`), `xref_resolve` (`_resolve_cross_references`), `llm_audit` (`_audit_with_llm`), and `citation_verify` (`_verify_citations`).
  - Passes `config={"callbacks": list(self._telemetry.get_llm_callbacks())}` into `self._compiled_graph.ainvoke(initial_state, config=...)` when callbacks are non-empty.
  - Emits `prompt_injection` (`security.app.prompt_injection`), `citation_quarantined` (`security.app.citation_quarantined`), and `record_llm_usage(...)`.
- **CLIs (`cli/audit.py`, `cli/ingest.py`):**
  - `cli/ingest.py` emits `admin.corpus.ingested` (`documents_processed`, `chunks_persisted`, `tenant_hash`) on success.
  - `cli/audit.py` passes `surface="cli"` and emits `security.app.ast_dos` if pre-filter `ScanWarning` includes `AST_PARSE_ERROR` / recursion warnings.
  - Both CLIs route `SecurityAuditEmitter` to `stderr` by default and flush/shutdown in `finally` without writing non-JSON lines to `stdout`.

### 4.5 Local `observability` Docker Compose Profile & Log Rotation
- `docker-compose.yml`:
  - Shared `x-default-logging` anchor: `driver: "json-file"`, `options: {max-size: "10m", max-file: "5"}` applied to `postgres` and all `observability` services.
  - Services under `profiles: ["observability"]` bound strictly to `127.0.0.1`:
    - `otel-collector` (`127.0.0.1:4317:4317`, `127.0.0.1:4318:4318`) -> exports traces to `tempo`, metrics to `prometheus`, logs to `loki`.
    - `tempo` (`127.0.0.1:3200:3200` internal/Grafana datasource).
    - `prometheus` (`127.0.0.1:9090:9090`).
    - `loki` (`127.0.0.1:3100:3100`).
    - `grafana` (`127.0.0.1:3000:3000`) pre-provisioned with `deploy/observability/grafana-datasources.yaml` linking Tempo, Prometheus, and Loki via `trace_id`.

### 4.6 Supply-Chain Lock & Local Dependency Inventory (`scripts/generate_dependency_inventory.py`)
- Reads `pyproject.toml` (`tomllib`) for declared direct dependencies (`[project].dependencies` and `[project.optional-dependencies]`) and `uv.lock` (`tomllib`) for exact resolved versions and transitive dependency graph edges (pure Python, offline, zero `shell=True`, zero network calls).
- Optionally enriches license/summary metadata from `importlib.metadata` if installed in the active environment.
- Outputs to `.local/dependency-inventory.md` and `.local/dependency-inventory.json`:
  - Direct vs. Transitive classification table (`name`, `version`, `kind: direct|transitive`, `direct_parents`, `license`).
  - Supply-chain & CVE remediation playbook (`uv lock --check`, `uv run pip-audit --strict --skip-editable`, `uv lock --upgrade-package <pkg>`, re-run `uv sync --extra dev` & `pip-audit`).
- `.gitignore` and `.dockerignore` include `.local/` and `logs/`.

---

## 5. Traceability Matrix

| Req ID | Layer / Module | Key Classes / Functions | Verification Target |
| :--- | :--- | :--- | :--- |
| `[REQ-01]` | `src/domain/ports/telemetry.py`, `src/domain/ports/__init__.py`, `src/infrastructure/observability/noop.py` | `TelemetryPort`, `TelemetrySpanHandle`, `SecurityAuditEvent`, `NoOpTelemetryAdapter` | `tests/unit/test_domain_purity.py`, `tests/unit/test_telemetry_adapters.py` |
| `[REQ-02]` | `src/infrastructure/observability/composite.py` | `CompositeTelemetryAdapter`, `build_telemetry_adapter` | `tests/unit/test_telemetry_adapters.py`, `tests/e2e/test_observability_e2e.py` |
| `[REQ-03]` | `src/domain/exceptions.py`, `src/infrastructure/config.py` | `ObservabilityConfigError`, `ObservabilitySettings`, `validate_http_base_url` | `tests/unit/test_observability_config.py` |
| `[REQ-04]` | `src/infrastructure/observability/scrubber.py`, `src/infrastructure/logging.py` | `scrub_text`, `scrub_value`, `safe_scrub`, `redact_sensitive_text`, `LogRedactionFilter` | `tests/unit/test_observability_scrubber.py`, `tests/unit/test_logging_and_metrics.py` |
| `[REQ-05]` | `src/infrastructure/observability/otel.py`, `sentry.py`, `llm_tracing.py`, `composite.py` | Bounded queues/timeouts, fail-open exception guards, `flush`, `shutdown` | `tests/unit/test_telemetry_adapters.py`, `tests/e2e/test_observability_e2e.py` |
| `[REQ-06]` | `src/infrastructure/observability/scrubber.py`, `src/infrastructure/config.py` | `pseudonymize_identifier`, `OBSERVABILITY_HMAC_KEY` fail-closed check | `tests/unit/test_observability_config.py`, `tests/unit/test_security_audit_events.py` |
| `[REQ-07]` | `src/infrastructure/observability/security_audit.py` | `SecurityAuditEmitter`, `clausecheck.security.audit` JSON emitter, `stderr` default & `logs/` rotation | `tests/unit/test_security_audit_events.py`, `tests/integration/test_observability_pipeline_integration.py` |
| `[REQ-08]` | `src/infrastructure/observability/otel.py`, `src/infrastructure/audit/graph.py` | `ScrubbingSpanProcessor`, `OTelTelemetryAdapter.start_span`, 5 pipeline spans, `trace_id` propagation | `tests/unit/test_telemetry_adapters.py`, `tests/integration/test_observability_pipeline_integration.py` |
| `[REQ-09]` | `src/infrastructure/observability/otel.py`, `src/infrastructure/observability/metrics.py` | 7 bounded-label metrics, `SecurityMetricsRegistry` bridge | `tests/unit/test_telemetry_adapters.py`, `tests/unit/test_security_audit_events.py` |
| `[REQ-10]` | `src/infrastructure/entrypoints/api/app.py`, `src/infrastructure/observability/otel.py` | Optional `GET /metrics` route, `hmac.compare_digest` bearer auth | `tests/integration/test_observability_pipeline_integration.py`, `tests/e2e/test_observability_e2e.py` |
| `[REQ-11]` | `src/infrastructure/observability/sentry.py` | `SentryTelemetryAdapter`, hardcoded `send_default_pii=False` & `include_local_variables=False`, `before_send` | `tests/unit/test_telemetry_adapters.py`, `tests/unit/test_observability_scrubber.py` |
| `[REQ-12]` | `src/infrastructure/observability/llm_tracing.py` | `ScrubbingLLMCallbackHandler`, `build_llm_callbacks` (`none \| langfuse \| langsmith`) | `tests/unit/test_telemetry_adapters.py`, `tests/unit/test_observability_scrubber.py` |
| `[REQ-13]` | `src/domain/ports/audit_engine.py`, `src/application/`, `src/infrastructure/audit/graph.py`, `api/app.py`, `cli/audit.py`, `cli/ingest.py` | `LangGraphAuditEngine`, `create_app`, `run_audit_cli`, `run_ingest_cli` | `tests/integration/test_observability_pipeline_integration.py`, `tests/e2e/test_observability_e2e.py` |
| `[REQ-14]` | `tests/unit/test_domain_purity.py`, `tests/e2e/test_observability_e2e.py` | AST purity gate + synthetic low-entropy test fixtures + live E2E surfaces | `uv run pytest`, `uv run pytest tests/e2e -m e2e -v`, `bandit`, `gitleaks` |
| `[REQ-15]` | `docker-compose.yml`, `deploy/observability/*.yaml` | `profiles: ["observability"]`, `127.0.0.1` bindings, `json-file` log rotation (`10m`/`5`) | `tests/unit/test_observability_infra_and_inventory.py` |
| `[REQ-16]` | `pyproject.toml`, `uv.lock`, `.gitignore`, `.dockerignore`, `scripts/generate_dependency_inventory.py` | Offline dependency inventory generator (`.local/dependency-inventory.md`/`.json`) + `pip-audit` | `uv lock --check`, `uv run pip-audit --strict --skip-editable`, `tests/unit/test_observability_infra_and_inventory.py` |
