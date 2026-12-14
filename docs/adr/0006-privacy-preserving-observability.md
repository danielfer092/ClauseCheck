# ADR-0006: Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** ClauseCheck Architecture & AppSec
- **Related:** `ADR-0001` (Clean / Hexagonal Architecture), `ADR-0005` (Random-Nonce XML Guardrails & Fail-Closed Grounding), `docs/security/threat-model.md`

---

## 1. Context

Sprint 3 (`003-langgraph-audit-engine`) established baseline local telemetry:
- Structured JSON logging with secret redaction (`LogRedactionFilter`).
- Volatile in-memory security counters (`SecurityMetricsRegistry`).

As ClauseCheck expands to external delivery surfaces (FastAPI REST API, CLI, upcoming `FastMCP` server and CI/CD SARIF workflows in Sprint 5, and cloud deployment / auth hardening in Sprint 6), this local baseline leaves critical security and operational blind spots:
1. **Security & Intrusion Visibility (OWASP A09 / STRIDE Repudiation):** No immutable audit trail or real-time alerting for administrative/privilege actions (corpus ingestion/mutation, API-key store changes, unsafe security configuration downgrades, PostgreSQL role violation attempts) or active intrusion signals (cross-tenant `403` BOLA probing, `401`/`429` credential brute-forcing, AST DoS attempts, SSRF blocks, prompt-injection breakouts, or fail-closed citation quarantines).
2. **System Health, Performance & Cost Visibility:** No latency percentiles (`p50`/`p95`/`p99`) split across AST pre-filtering, PostgreSQL/`pgvector` hybrid RRF retrieval, cross-reference resolution, LLM inference, and deterministic citation verification, nor persistent tracking of upstream `502`/`503` failures, DB pool/query latency, or the `€0` `short_circuit` ratio.
3. **Agentic / LLM Traceability:** No node-level visibility into `LangGraphAuditEngine` state transitions, token usage, or bounded citation self-correction loops.
4. **Surface & Method Adoption:** No persistent breakdown of invocations by surface (`cli`, `api`, `mcp`), tenant tier, or `force_llm_audit` usage.

**Core Security Tension:** ClauseCheck processes proprietary customer source code, manifests, `.env`-adjacent repository trees, and confidential `internal_policy` documents. Enabling default third-party observability SDKs (e.g., Sentry with local variables/PII enabled, or LangSmith with raw prompt logging) would exfiltrate regulated source code and internal governance rules outside the trust boundary, directly contradicting `ADR-0005`. Conversely, failing to log and alert on administrative changes, privilege boundaries, or intrusion spikes leaves breaches undetected.

---

## 2. Decision

ClauseCheck adopts a **four-pillar, privacy-preserving observability and security auditing architecture** built on **OpenTelemetry (OTel)**, **Sentry**, **dual-mode LLM tracing (Langfuse self-hosted / LangSmith scrubbed)**, and a dedicated **Immutable Security Audit Trail & SIEM Alerting** channel—strictly isolated behind a pure domain port (`TelemetryPort`) with adapters confined to `src/infrastructure/observability/`.

### 2.1 Hexagonal Boundary & Domain Purity (`ADR-0001`)

- `src/domain/` and `src/application/` **MUST NOT** import `opentelemetry`, `sentry_sdk`, `langsmith`, `langfuse`, or any telemetry SDK.
- Define a minimal, dependency-free `TelemetryPort` (`Protocol`) in `src/domain/ports/telemetry.py`.
- Place **all** adapters—including `NoOpTelemetryAdapter` (used in unit tests and offline CLI runs)—exclusively inside `src/infrastructure/observability/` (e.g., `src/infrastructure/observability/noop.py`), never inside `src/domain/ports/`.

### 2.2 Four-Pillar Observability & Security Audit Stack

| Pillar | Technology | Primary Role in ClauseCheck | Default State |
| :--- | :--- | :--- | :--- |
| **1. Traces & Metrics Spine** | **OpenTelemetry (`opentelemetry-sdk`)** | Distributed traces across FastAPI, AST scanner, PostgreSQL/`pgvector`, and LangGraph nodes; latency histograms, `short_circuit` ratio, upstream `502`/`503` rates, and low-cardinality counters via OTLP or gated `/metrics`. | Disabled unless `OTEL_EXPORTER_OTLP_ENDPOINT` or internal Prometheus export is explicitly enabled. |
| **2. Error & APM Alerting** | **Sentry (`sentry-sdk`)** | Exception grouping, `502`/`503` upstream provider outages (`EmbeddingDimensionError`, `LLMProviderError`, DB disconnects), and fatal worker failures. | Disabled unless `SENTRY_DSN` is set. |
| **3. Immutable Security Audit Trail & Intrusion Alerting** | **Unsampled JSON Audit Emitter -> Append-Only Sink / SIEM** (+ PostgreSQL `pgaudit` / DDL logging) | Forensic, unsampled audit records for administrative actions, permission/config changes, DB privilege violations, and intrusion bursts, routed to external WORM/append-only storage (90d hot / 365d retention) with P1/P2 alerting rules. | Emits structured `clausecheck.security.audit` JSON to stdout/syslog in Sprint 4; external SIEM/WORM shipping in Sprint 6. |
| **4. LLM & Graph Tracing** | **Langfuse (self-hosted)** or **LangSmith (scrubbed)** | Node-level `LangGraphAuditEngine` traces, token/cost accounting, RRF retrieval latency, and citation self-correction loop counts. | `OBSERVABILITY_LLM_BACKEND=none` (strict opt-in). |

**LLM Backend Guidance:**
- **Regulated / Enterprise / Production:** Prefer **self-hosted Langfuse** (via OpenTelemetry / LangChain callback inside the customer VPC or private cluster) so trace metadata never leaves the controlled perimeter.
- **Development / Staging / Non-Sensitive Workloads:** **LangSmith** is permitted **only** when the mandatory scrubbing wrapper is active (structural metadata only, raw untrusted inputs/outputs stripped).

### 2.3 Single-Adapter, Three-Mode `.env`-Driven Operating Model

ClauseCheck **MUST NOT** maintain separate codebases or vendor-specific forks for local vs. cloud environments. A **single set of protocol-driven adapters** inside `src/infrastructure/observability/` composes dynamically at startup (via `CompositeTelemetryAdapter` / `build_telemetry_adapter(ObservabilitySettings())`) solely from standard `.env` endpoints and DSNs, enabling seamless transitions or hybrid combinations (e.g., cloud Sentry alerts + local Grafana/OTLP):

| Mode | `.env` Configuration | Runtime Behavior |
| :--- | :--- | :--- |
| **0. Off (Default)** | `SENTRY_DSN=""`<br>`OTEL_EXPORTER_OTLP_ENDPOINT=""`<br>`OBSERVABILITY_LLM_BACKEND="none"` | Injects `NoOpTelemetryAdapter` for external exporters (zero outbound connections, zero telemetry overhead — ideal for unit tests, CI, and offline CLI runs). |
| **1. Local Self-Hosted (No SaaS Accounts)** | `OTEL_EXPORTER_OTLP_ENDPOINT="http://localhost:4318"`<br>`OBSERVABILITY_LLM_BACKEND="langfuse"`<br>`LANGFUSE_HOST="http://localhost:3001"` | Ships traces, metrics, and LLM spans to the local Docker stack (`docker compose --profile observability up`). Nothing leaves the host. |
| **2. Cloud / SaaS (Free Tier or Production)** | `SENTRY_DSN="https://...@sentry.io/..."`<br>`OTEL_EXPORTER_OTLP_ENDPOINT="https://otlp-gateway-..."`<br>`OBSERVABILITY_LLM_BACKEND="langfuse"`<br>`LANGFUSE_HOST="https://cloud.langfuse.com"` | Uses the exact same adapters and `scrubber.py` pipeline against managed endpoints (with `OBSERVABILITY_HASH_TENANT_ID=true` recommended). |

**Mode Security Invariants:**
- **Loopback HTTP vs. Production TLS:** `http://localhost:*` / `http://127.0.0.1:*` endpoints are permitted for **Mode 1** local containers, but when `ENVIRONMENT="production"`, `ObservabilitySettings` **MUST** reject plain `http://` schemes for non-loopback `OTEL_EXPORTER_OTLP_ENDPOINT` or `LANGFUSE_HOST` targets (`https://` required for external transport).
- **Mode 0 Local Audit Continuity:** Disabling external exporters in **Mode 0** eliminates outbound network traffic only; `security_audit.py` **MUST** continue emitting scrubbed `clausecheck.security.audit` JSON lines (`admin.*`, `tenant_403`, `auth_401`) to `stdout` so forensic audit trails remain active.

### 2.4 Non-Negotiable Privacy, Cardinality & Scrubbing Invariants

Every outbound telemetry channel (OTel `SpanProcessor`, Sentry `before_send` / `before_send_transaction`, `security_audit.py` SIEM emitter, and LLM tracer callbacks) **MUST** enforce the following controls before any payload leaves the process:

1. **Zero Source Code & Untrusted Context Export:**
   - Strip all `<untrusted_context_*>...</untrusted_context_*>` XML blocks, `<scanned_code_*>...</scanned_code_*>`, `code_excerpts`, `inline_payload` file contents, `README.md` bodies, and raw `evidence` snippets.
   - Replace stripped fields with deterministic structural metadata only: `payload_bytes`, `file_count`, `signal_count`, and SHA-256 content digest if correlation is required.
2. **Zero Internal Policy Leakage:**
   - Never export raw `content` of `NormativeChunk` records (especially `source_type="internal_policy"`).
   - Export only structural identifiers: `chunk_id`, `article_ref`, `source_type`, `hierarchy_level`, and `version_date`.
3. **Mandatory Secret & Credential Redaction (`scrubber.py`):**
   - Implement both recursive dictionary/attribute redaction by sensitive key name (`api_key`, `secret`, `token`, `password`, `authorization`, `x-api-key`, `dsn`, `database_url`) **and** hardened regex scrubbing supporting both `KEY=val` and JSON-quoted `"api_key": "val"` patterns (`GOOGLE_API_KEY`, `GROQ_API_KEY`, `AUDIT_API_KEYS_JSON`, `SENTRY_DSN`, `LANGSMITH_API_KEY`, `LANGFUSE_SECRET_KEY`, `OBSERVABILITY_HMAC_KEY`, `Bearer`, `X-API-Key`, credentialed PostgreSQL URIs).
4. **Hardened Sentry SDK Configuration:**
   - `send_default_pii=False` and `include_local_variables=False` (hardcoded; cannot be overridden via env in `production`, preventing stack-frame dumps of in-memory source code or prompts).
   - Strip HTTP request bodies and sensitive headers (`X-API-Key`, `Authorization`, `Cookie`) inside `before_send`.
5. **Dedicated HMAC Tenant Pseudonymization:**
   - When `OBSERVABILITY_HASH_TENANT_ID=true` (recommended for external SaaS and SIEM logs), hash `tenant_id` and `client_ip` using a dedicated `OBSERVABILITY_HMAC_KEY: SecretStr` (`HMAC-SHA256`), completely decoupled from `AUDIT_API_KEYS_JSON`.
   - Enabling `OBSERVABILITY_HASH_TENANT_ID=true` without `OBSERVABILITY_HMAC_KEY` **MUST** fail closed at startup (`ConfigError` / `ValueError`), never falling back to a static or weak key.
6. **Low-Cardinality Metrics & Protected `/metrics` Endpoint:**
   - Prometheus / OTel metrics **MUST NOT** attach unbounded high-cardinality labels (`tenant_id`, raw client IP, request UUID, or raw file paths); restrict metric labels to bounded enums (`surface`, `grounding_status`, `event_type`, `provider`, `model`, `status_class`). Per-tenant/per-IP forensic correlation belongs strictly in unsampled Security Audit events (`tenant_hash`, `source_ip_hash`).
   - `/metrics` **MUST** remain disabled by default in `production` and, when enabled, bind exclusively to an internal port/network or require dedicated bearer authentication.
7. **Fail-Open for Availability, Fail-Closed for Privacy:**
   - Exporter timeouts, invalid DSNs, or collector outages **MUST** degrade gracefully (bounded async batch queues, short export timeouts, drop-on-full) and **MUST NEVER** fail or block a compliance audit.
   - Conversely, if `scrubber.py` itself raises an unexpected error, the outbound event **MUST** be dropped rather than exported unscrubbed (`telemetry_scrubber_dropped_total` incremented).

---

## 3. Core Telemetry, Audit Trail & Intrusion Alerting Catalog

### 3.1 Immutable Security Audit Events (`security_audit.py` -> Unsampled JSON / SIEM)

Every security or administrative event **MUST** emit a structured JSON audit record with the following minimum schema (no raw payloads, secrets, or source code):

```json
{
  "event_id": "uuid4",
  "timestamp_utc": "2026-12-14T16:30:00Z",
  "event_type": "admin.corpus.ingested | security.auth.tenant_mismatch | ...",
  "severity": "CRITICAL | HIGH | MEDIUM | LOW",
  "surface": "api | cli | mcp | db | config",
  "actor_hash": "hmac_sha256_or_system",
  "tenant_hash": "hmac_sha256_or_global",
  "source_ip_hash": "hmac_sha256_or_local",
  "target_resource": "normative_chunks | /api/v1/audit | SecuritySettings",
  "outcome": "SUCCESS | DENIED | BLOCKED | FAILED",
  "trace_id": "otel_trace_id_or_null",
  "metadata": {}
}
```

### 3.2 Administrative Change, Intrusion & Operational Alerting Matrix

| Alert Category | Event / Metric Signal | Trigger / Threshold | Severity | Operational Intent |
| :--- | :--- | :--- | :--- | :--- |
| **Admin / Corpus Mutation** | `admin.corpus.ingested` / `admin.corpus.modified` | Every `public_law` or `internal_policy` ingestion/upsert (`documents_processed`, `chunks_persisted`, `tenant_hash`). | **P2 (Immediate Audit)** | Detects unauthorized corpus poisoning or unscheduled policy changes. |
| **Admin / Auth Key Store** | `admin.auth.keys_loaded` / `admin.auth.keys_changed` / `auth_store_503` | Key count/digest change on reload or `503` unconfigured keys in `production`. | **P1 (Immediate)** | Detects tampered `AUDIT_API_KEYS_JSON` or broken fail-closed auth posture. |
| **Admin / Security Downgrade** | `admin.security.config_downgrade` | Startup with `ENVIRONMENT=development`, `ALLOW_DEV_UNAUTHENTICATED=true`, or `OBSERVABILITY_HASH_TENANT_ID=false` outside local dev. | **P1 (Immediate)** | Catches accidental or malicious weakening of production security controls. |
| **Admin / DB Privilege Abuse** | `admin.db.privilege_violation` + PostgreSQL `pgaudit` (`log_statement='ddl'`) | `>= 1` denied `INSERT`/`UPDATE`/`DELETE`/DDL attempt by `clausecheck_audit_ro` or unexpected role grant change. | **P1 (Immediate)** | Detects RCE attempting corpus tampering or lateral escalation in PostgreSQL. |
| **Intrusion / BOLA Cross-Tenant** | `security.auth.tenant_mismatch` (`tenant_403`) | `>= 1` event (P2 alert) or `>= 3` events within `5 min` (P1 page). | **P1 / P2** | Valid `X-API-Key` querying another tenant strongly signals stolen key or enumeration. |
| **Intrusion / Brute Force & Flood** | `security.auth.failed` (`auth_401`) + `security.rate_limited` (`rate_limit_429`) | `>= 10` `401` or `>= 20` `429` from same `source_ip_hash` or targeting `> 3` `tenant_hash` values in `5 min`. | **P2** | Detects credential stuffing, API-key brute-forcing, or HTTP DoS. |
| **Intrusion / Active App Attack** | `prompt_injection_neutralized`, `ast_dos_triggered`, `path_traversal_422`, `ssrf_blocked` | `>= 5` blocked events from a single `actor_hash` / `source_ip_hash` within `10 min` (or `>= 1` `ssrf_blocked`). | **P2** | Detects active prompt-injection probing, AST bomb DoS, or SSRF attempts. |
| **Cost Abuse / Bypass** | `force_llm_audit` ratio vs `short_circuit` baseline | `force_llm_audit=true` volume > 3x rolling tenant baseline in `15 min`. | **P3** | Detects financial exhaustion of LLM/embedding quotas. |
| **System Health / Upstream & DB** | `502 UPSTREAM_PROVIDER_ERROR`, `503 PERSISTENCE_UNAVAILABLE`, `citation_quarantined` | Upstream error rate `> 5%` over `5 min`, DB `503 >= 3` in `5 min`, or `telemetry_scrubber_dropped_total > 0`. | **P1 / P2** | Detects Gemini/Ollama/Groq outages, PostgreSQL unavailability, or silent scrubber blindness. |

### 3.3 OpenTelemetry Spans & Operational Health Metrics

- **Spans:**
  - `clausecheck.audit.request` (`surface`, `tenant_hash`, `as_of_date`, `force_llm_audit`, `short_circuited`, `grounding_status`)
  - `clausecheck.prefilter.scan` (`file_count`, `signal_count`, `shadow_ai_detected`, `warning_count`, `duration_ms`)
  - `clausecheck.rag.retrieve` (`query_count`, `rrf_candidates`, `selected_chunks`, `public_law_count`, `internal_policy_count`, `xref_hops`, `unresolved_xref_count`)
  - `clausecheck.llm.audit` (`provider`, `model`, `prompt_tokens`, `completion_tokens`, `retry_count`, `citation_self_corrections`)
  - `clausecheck.grounding.verify` (`candidate_count`, `verified_count`, `quarantined_count`, `needs_human_review`)
- **Low-Cardinality Metrics (OTel / Prometheus):**
  - `clausecheck_audit_duration_seconds` (Histogram; labels: `surface`, `short_circuited`, `grounding_status`)
  - `clausecheck_stage_duration_seconds` (Histogram; labels: `stage`: `prefilter`|`rag_retrieve`|`xref_resolve`|`llm_audit`|`citation_verify`)
  - `clausecheck_audit_requests_total` (Counter; labels: `surface`, `grounding_status`, `short_circuited`)
  - `clausecheck_http_errors_total` (Counter; labels: `status_class`: `4xx`|`5xx`, `error_code`)
  - `clausecheck_security_events_total` (Counter; labels: `event_type`: `auth_401`|`tenant_403`|`allowlist_422`|`rate_limit_429`|`ssrf_blocked`|`ast_dos`|`prompt_injection`|`citation_quarantined`|`admin_change`)
  - `clausecheck_telemetry_scrubber_dropped_total` (Counter; labels: `channel`: `otel`|`sentry`|`siem`|`llm`)
  - `clausecheck_llm_tokens_total` (Counter; labels: `provider`, `model`, `token_type`: `input`|`output`)

---

## 4. Target Module Layout

```text
src/
├── domain/
│   └── ports/
│       └── telemetry.py              # Pure TelemetryPort Protocol & event DTOs (Zero SDK imports)
└── infrastructure/
    └── observability/
        ├── __init__.py
        ├── metrics.py                # Existing Sprint 3 thread-safe in-memory security counters
        ├── noop.py                   # NoOpTelemetryAdapter (Mode 0 / unit tests / offline CLI)
        ├── composite.py              # CompositeTelemetryAdapter + .env-driven mode factory
        ├── scrubber.py               # Recursive dict/attribute + regex secret, XML-nonce, code & policy scrubber
        ├── security_audit.py         # Unsampled JSON security & admin audit trail emitter
        ├── otel.py                   # OpenTelemetry TracerProvider, MeterProvider, ScrubbingSpanProcessor
        ├── sentry.py                 # Hardened sentry_sdk.init() + before_send scrubber
        └── llm_tracing.py            # Dual-mode Langfuse / scrubbed LangSmith callback factory
```

Configuration lives in `src/infrastructure/config.py` under `ObservabilitySettings` (`SecretStr` for `sentry_dsn`, `langsmith_api_key`, `langfuse_secret_key`, and `observability_hmac_key`; `validate_http_base_url` for OTLP/Langfuse endpoints to prevent SSRF).

---

## 5. Consequences

### Positive
- End-to-end forensic visibility into administrative changes, privilege violations, active intrusion patterns, latency bottlenecks per pipeline stage, upstream outages, LLM token consumption, and `short_circuit` savings across CLI, REST API, and future MCP surfaces.
- Separates sampled APM/traces from unsampled, tamper-resistant security audit logs (EU AI Act Art. 12 & OWASP A09 alignment).
- Avoids metric cardinality DoS and vendor lock-in while preserving `ADR-0001` domain purity and `ADR-0005` confidentiality guarantees.

### Negative & Trade-offs
- Scrubbing raw prompts and code excerpts means developers cannot replay exact customer source code inside SaaS dashboards; reproducing LLM edge cases relies on synthetic fixtures and local E2E tests.
- External WORM/SIEM shipping and PostgreSQL `pgaudit` introduce infrastructure configuration overhead in Sprint 6 cloud deployments.
- Adds optional runtime dependencies (`opentelemetry-api`, `opentelemetry-sdk`, `sentry-sdk`, `langfuse`/`langsmith`), which must remain audited under `uv run pip-audit --strict --skip-editable` and `uv run bandit -c pyproject.toml -r src -ll`.

### Mandatory Verification Gates
Before merging any implementation of this ADR, unit and integration tests **MUST** verify:
1. `test_domain_purity.py` confirms zero observability SDK imports in `src/domain/` and `src/application/` (and `NoOpTelemetryAdapter` lives outside `src/domain/`).
2. `test_observability_scrubber.py` asserts that synthetic `.env` tokens, JSON-quoted secrets (`"api_key": "..."`), `X-API-Key` headers, credentialed DB URIs, `<untrusted_context_*>` blocks, and `internal_policy` chunk texts are stripped from Sentry events, OTel spans, SIEM audit records, and LLM trace payloads.
3. `test_security_audit_events.py` verifies `admin.corpus.ingested`, `admin.auth.keys_changed`, `admin.security.config_downgrade`, `tenant_403`, and `auth_401`/`rate_limit_429` emit unsampled structured JSON records with HMAC-hashed tenant/IP identifiers (fail-closed if `OBSERVABILITY_HMAC_KEY` is absent) and zero high-cardinality metric labels.
4. Fail-closed privacy test: a scrubber exception drops the telemetry event and increments `telemetry_scrubber_dropped_total` rather than sending raw data.
5. Fail-open availability test: an unreachable OTLP/Sentry endpoint does not fail `POST /api/v1/audit` or the CLI.
6. Mode-routing & TLS guard test: Mode 0 injects `NoOpTelemetryAdapter` with zero outbound network sockets while keeping local `security_audit.py` stdout active; hybrid `.env` mixes work via `CompositeTelemetryAdapter`; and `ENVIRONMENT="production"` rejects non-loopback `http://` OTLP/Langfuse URLs.

---

## 6. Rollout Plan

- **Sprint 4 (`004-privacy-preserving-observability`):** Introduce `TelemetryPort`, `NoOpTelemetryAdapter`, `CompositeTelemetryAdapter` (3-mode `.env` factory), `scrubber.py`, `security_audit.py` (`admin.*` & intrusion event emitters), OpenTelemetry stage histograms/traces across CLI/API, hardened Sentry alerting, and dual-mode Langfuse / scrubbed LangSmith callbacks.
- **Sprint 5 (`FastMCP`, SARIF & CI/CD):** Extend `TelemetryPort` instrumentation (`surface="mcp"`) to the `FastMCP` IDE server, transparency generators, and SARIF CI/CD workflows.
- **Sprint 6 (Cloud, Auth & Production Hardening):** Add OTLP collector & external append-only SIEM/WORM shipping manifests, PostgreSQL `pgaudit` / DDL logging configuration, self-hosted Langfuse `docker-compose` profile, P1/P2 intrusion + SLO alerting dashboards, and production auth/cloud hardening.
