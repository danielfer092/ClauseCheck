# ClauseCheck Security Threat Model

- **Methodology:** Microsoft SDL (STRIDE) + OWASP Top 10 for LLM Applications + OWASP API Security Top 10 + OWASP Logging / Security Monitoring (`A09`)
- **Scope:** System-wide living threat model — Baseline covering Sprints 1–3 (Legal Ingestion CLI/PDF/YAML, Static AST & Manifest Pre-Filter, LangGraph Audit Engine, FastAPI REST API, Audit CLI, PostgreSQL/`pgvector` Persistence, Container Packaging, and CI/CD Pipeline, verified via unit, integration, and E2E test suites), with planned extensions for Sprint 4 (`004-privacy-preserving-observability` / `ADR-0006` OTel/Sentry/Security Audit Trail), Sprint 5 (`FastMCP` IDE Server, SARIF, CI/CD PR Gates), and Sprint 6 (Cloud Deployment, Auth Hardening, Append-Only SIEM/WORM & `pgaudit`)
- **Last Updated:** 2026-12-14
- **Architectural References:**
  - [ADR-0005: Random-Nonce XML Guardrails and Fail-Closed Citation Grounding](../adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)
  - [ADR-0006: Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting](../adr/0006-privacy-preserving-observability.md) *(Proposed — Sprints 4–6)*

---

## 1. System Overview & Trust Boundaries

ClauseCheck evaluates untrusted repository artifacts against bi-temporal, multi-tenant normative clauses. Every boundary transition enforces **Zero-Trust allowlist validation** before sanitization or downstream processing.

```mermaid
flowchart LR
    Client["Untrusted HTTP Client / CLI"] -->|"TB-1: X-API-Key, Rate Limit, Allowlist, Size Bounds"| API["FastAPI App (Non-Root Container)"]
    API -->|"TB-2: In-Memory AST Parse (No Disk I/O)"| Scanner["InMemoryArtifactScanner & Pre-Filter (€0)"]
    Scanner -->|"TB-3: Tenant/Date-Scoped Read-Only SQL"| DB["PostgreSQL + pgvector (127.0.0.1, clausecheck_audit_ro)"]
    Scanner -->|"TB-4: Random-Nonce XML Guardrail"| LLM["External / Local LLM Provider (Gemini / Groq / Ollama)"]
    LLM -->|"TB-5: Fail-Closed Citation Gate"| Verifier["verify_candidate_findings -> AuditReport"]
    API -->|"TB-6 (Sprints 4-6): Fail-Closed Scrubber & HMAC Audit"| Telemetry["OTLP / Sentry / Langfuse / Append-Only SIEM"]
```

| Boundary ID | Crossing | Trust Assumption | Primary Controls |
| :--- | :--- | :--- | :--- |
| **TB-1** | External Client -> FastAPI API | Client is untrusted; may spoof `tenant_id`, send oversized payloads, or attempt path traversal. | `ApiKeyAuthenticator` (`hmac.compare_digest`), `InMemoryRateLimiter`, `validate_tenant_id`, `extra="forbid"`, HTTP `413` ceilings, `SecurityHeadersMiddleware`. |
| **TB-2** | Inline Payload -> Static Scanner | Submitted Python/YAML/README files may contain deeply nested AST bombs, unsafe YAML tags, control-char paths, or `.env` secrets. | `InlineFileArtifact` & `AuditHttpRequest` POSIX path, control-char (`[\x00-\x1f\x7f]`) & `.env` rejection, `yaml.safe_load`, defensive catch of `(SyntaxError, ValueError, RecursionError, MemoryError)` in `InMemoryArtifactScanner`. |
| **TB-3** | Audit Engine -> PostgreSQL | Adapter bugs or compromised API workers must not read cross-tenant rows or modify normative data. | Parameterized SQLAlchemy CTEs, `validate_chunk_scope` defense-in-depth, least-privilege `clausecheck_audit_ro` (`SELECT` only), loopback binding `127.0.0.1:5432`. |
| **TB-4** | Untrusted Text -> LLM Provider | Repository text or caller-supplied `PrefilterAssessment` signals may carry indirect prompt injections; upstream LLM may suffer transient outages or malformed responses. | `PromptGuardrail` (>=128-bit random-nonce XML tags encapsulating untrusted context, code excerpts, signals, and tags; breakout neutralization; char caps), `http`/`https` URL validation, granular `httpx.Timeout`, `tenacity` retries. |
| **TB-5** | LLM Output -> `AuditReport` | LLM output is untrusted and prone to citation hallucination, malformed empty fields, or clearing escalation flags. | Strict Pydantic v2 `AuditLLMOutput`, deterministic `verify_finding_citation`, `(UnverifiedCitationError, InvalidAuditFindingError)` quarantine, bounded retry loop, fail-closed `AuditReport` validator, immutable `needs_human_review`. |
| **TB-6** *(Planned Sprints 4–6, `ADR-0006`)* | App / CLI -> OTel / Sentry / Langfuse / SIEM | External telemetry sinks must be treated as external disclosure channels; local container logs can be lost or tampered with on host compromise. | Mandatory `scrubber.py` (strips source code, XML blocks, `internal_policy` text, and secrets; fail-closed drop on scrubber error), `send_default_pii=False`, `include_local_variables=False`, `OBSERVABILITY_HMAC_KEY` pseudonymization, unsampled append-only SIEM shipping. |

---

## 2. Critical Assets Matrix

### Non-Negotiable Data Handling Invariant: Client Code Zero-Persistence
Client source code, manifests, docstrings, and `README.md` excerpts supplied in `InlineRepositoryPayload`, `code_excerpts`, and `UntrustedContext` are processed **strictly in memory**. They must not be written to local container disk, stored in PostgreSQL, or emitted into structured logs, telemetry spans, or HTTP error responses.

| Asset | Primary Security Properties | Impact if Compromised | Primary Controls in ClauseCheck |
| :--- | :--- | :--- | :--- |
| **Client Source Code & Manifests** (`InlineRepositoryPayload`, `code_excerpts`, `UntrustedContext`) | Confidentiality | Intellectual property leakage, contractual breach, or exposure of embedded personal data. | **Zero-Persistence** (in-memory `InMemoryArtifactScanner`, zero disk/DB/log storage), `.env` exclusion, €0 AST pre-filter avoiding unnecessary LLM calls, per-section truncation ceilings; `ADR-0006` `scrubber.py` for Sprint 4–6 telemetry. |
| **Multi-Tenant Internal Policies** (`normative_chunks` where `source_type = 'internal_policy'`) | Confidentiality & Integrity | Cross-tenant disclosure of proprietary governance rules or tampering with compliance controls. | `X-API-Key` bound to `tenant_id` (`403` on mismatch), `validate_tenant_id` allowlist, PostgreSQL CTE tenant filter, `validate_chunk_scope` defense-in-depth, `clausecheck_audit_ro` read-only DB role. |
| **Audit Verdict & Citation Integrity** (`AuditReport`, `citation_verified`, `needs_human_review`) | Integrity | False negatives from prompt injection or hallucinated legal articles leading to non-compliant deployments (EU AI Act / GDPR). | Random-nonce XML `PromptGuardrail`, immutable `needs_human_review` propagation, deterministic `verify_finding_citation`, fail-closed `AuditReport` invariant ([ADR-0005](../adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)). |
| **Credentials & Secrets** (`AUDIT_API_KEYS_JSON`, `GOOGLE_API_KEY`, `GROQ_API_KEY`, DB URIs, Telemetry Keys) | Confidentiality | Tenant impersonation, financial DoS via upstream LLM abuse, unauthorized DB access, or telemetry forgery. | `SecretStr`, `LogRedactionFilter`, constant-time `hmac.compare_digest`, `.dockerignore` excluding `.env*`, `gitleaks` in CI, non-hardcoded `NOLOGIN` DB roles in `init-db.sql`. |
| **Public Normative Corpus** (`source_type = 'public_law'`: EU AI Act, GDPR, guidelines) | Integrity & Availability | Data poisoning or deletion corrupts or halts compliance audits across all tenants. | Role separation (`clausecheck_audit_ro` has `SELECT` only; only `clausecheck_ingest` can `INSERT`/`UPDATE`, with no `DELETE` or DDL), version-controlled seed YAML corpus in Git. |
| **Security Audit Trail & Intrusion Signals** (`admin.*` & intrusion events, `ADR-0006`) | Integrity & Availability | Silent privilege escalation, undetected corpus tampering, or unattributed cross-tenant probing (`Repudiation`). | **Sprint 3:** `SecurityMetricsRegistry` + `LogRedactionFilter` JSON logs. **Sprints 4–6 (`ADR-0006`):** unsampled `security_audit.py` events shipped off-host to append-only WORM/SIEM + PostgreSQL `pgaudit` & P1/P2 alerting. |

---

## 3. Threat & Mitigation Matrix (STRIDE + OWASP LLM / API)

| ID | Category | Threat Scenario | Implemented Mitigation (Sprint 3 Baseline) & Planned Controls (`ADR-0006`) | Verification Target |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **T / OWASP LLM01** | Indirect prompt injection in `README.md`, docstrings, `InlineFileArtifact.path`, or HTTP-supplied `PrefilterAssessment` signals attempts to break out of delimiters and suppress findings. | **Implemented:** `PromptGuardrail` generates >=128-bit random hex nonce per audit, strips control chars, neutralizes breakout tags and echoed nonces, isolates untrusted text, code excerpts, signals, and tags strictly inside `<untrusted_context_{nonce}>` / `<scanned_code_{nonce}>`, rejects control chars in file paths, and preserves `needs_human_review=True` immutably. | `tests/unit/test_prompt_guardrail.py`, `tests/unit/test_langgraph_audit_engine.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-02** | **T / OWASP LLM09** | Auditor LLM hallucinates a `chunk_id`, cites an expired/future `version_date`, emits blank finding fields, or invents an article reference. | **Implemented:** `verify_candidate_findings()` normalizes optional whitespace fields, catches `(UnverifiedCitationError, InvalidAuditFindingError)`, validates against active retrieved chunks with bounded retries (`max_citation_retries=2`), and quarantines unverified findings fail-closed (`needs_human_review=True`). | `tests/unit/test_audit_entities.py`, `tests/unit/test_audit_rules.py`, `tests/unit/test_langgraph_audit_engine.py` |
| **T-03** | **S & I / OWASP API1 & API2** | Attacker calls `POST /api/v1/audit` without a valid key, uses `tenant_a`'s key to query `tenant_b` (`BOLA`), or injects malformed `tenant_id` (`../admin`). | **Implemented:** `validate_tenant_id` enforces `^[a-zA-Z0-9_-]{1,64}$` across HTTP/App/DB; `ApiKeyAuthenticator` uses `hmac.compare_digest` (`401` invalid/missing, `403` tenant mismatch, `503` fail-closed in `production`). **Planned (`ADR-0006`):** immediate P1/P2 SIEM alerting on `tenant_403` and `auth_401` spikes. | `tests/unit/test_audit_api_security.py`, `tests/unit/test_repository_input_validation.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-04** | **I / Path Traversal** | HTTP client passes a `repository_path` field or `../../etc/passwd` inside `InlineFileArtifact.path` to read host files. | **Implemented:** `AuditHttpRequest` omits `repository_path` with `extra="forbid"` (`422`); `InlineFileArtifact` & `AuditHttpRequest` reject absolute paths, Windows drives, control chars (`[\x00-\x1f\x7f]`), `..` segments, and real `.env` files; `InMemoryArtifactScanner` performs zero disk I/O. | `tests/unit/test_audit_entities.py`, `tests/unit/test_in_memory_artifact_scanner.py`, `tests/unit/test_audit_api.py` |
| **T-05** | **D / OWASP API4** | Attacker sends deeply nested Python source (`((((...))))`) to crash `ast.parse()` (AST DoS), oversized payloads, or floods `POST /api/v1/audit` / `force_llm_audit` to exhaust LLM quota. | **Implemented:** `InMemoryArtifactScanner` catches `(SyntaxError, ValueError, RecursionError, MemoryError)` as scan warnings; API enforces file count and byte ceilings (`413`); `InMemoryRateLimiter` enforces per-IP/tenant sliding windows (`429` + `Retry-After`). **Planned (`ADR-0006`):** alerting on `ast_dos` bursts and abnormal `force_llm_audit` cost ratios. | `tests/unit/test_in_memory_artifact_scanner.py`, `tests/unit/test_audit_api.py`, `tests/unit/test_audit_api_security.py` |
| **T-06** | **I / OWASP LLM06 & A09** | API keys, `Bearer` tokens, `X-API-Key`, stack traces, or credentialed PostgreSQL URIs leak into logs or `5xx` HTTP responses. | **Implemented:** `SecretStr` in config, `LogRedactionFilter` in `src/infrastructure/logging.py`, sanitized `ErrorResponse` on `502`/`503` (including `EmbeddingDimensionError`), `ENVIRONMENT="production"` disabling `/docs`/`/redoc`/`/openapi.json`, and 5 defensive HTTP security headers. | `tests/unit/test_logging_and_metrics.py`, `tests/unit/test_audit_api.py`, `tests/unit/test_compliance_auditor_llms.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-07** | **E / Least Privilege** | Compromised API process attempts to `INSERT`, `UPDATE`, `DELETE`, or `DROP` rows in `normative_chunks`, or accesses PostgreSQL from the LAN. | **Implemented:** `scripts/init-db.sql` revokes `PUBLIC` grants and separates `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) from `clausecheck_audit_ro` (`SELECT` only); `docker-compose.yml` binds `127.0.0.1:5432:5432`; `Dockerfile` upgrades Debian runtime packages and runs as non-root `USER`. | `tests/unit/test_persistence_config_and_mapping.py`, `tests/unit/test_container_and_ci_security.py`, `tests/integration/test_audit_engine_postgres.py` |
| **T-08** | **T / SSRF & Supply Chain** | Misconfigured `OLLAMA_BASE_URL` (or future OTLP/Langfuse endpoints) targets non-HTTP schemes (`file://`, `ftp://`), or vulnerable Python/OS dependencies enter production. | **Implemented:** `LLMSettings` & `EmbeddingSettings` restrict `ollama_base_url` to `http`/`https` with non-empty hostname and granular `httpx.Timeout`; locked `uv.lock` builds; `Dockerfile` patches Debian OS CVEs; CI enforces `bandit`, `pip-audit --strict --skip-editable`, Trivy (`HIGH,CRITICAL`), and Gitleaks. | `tests/unit/test_compliance_auditor_llms.py`, `tests/unit/test_audit_api_security.py`, `tests/unit/test_container_and_ci_security.py`, `.github/workflows/ci.yml` |
| **T-09** | **R & I / OWASP A09 & LLM06** *(Planned Sprints 4–6, `ADR-0006`)* | Unauthorized administrative changes (corpus ingestion/mutation, API-key store edits, `ENVIRONMENT=development` downgrade), silent DB privilege tampering, or source-code/policy leakage through external OTel/Sentry/LLM tracing SDKs. | **Planned (`ADR-0006`):** Unsampled `security_audit.py` events (`admin.*`, intrusion spikes) shipped off-host to append-only WORM/SIEM + PostgreSQL `pgaudit`/`log_statement='ddl'`; P1 alerts on `admin.auth.keys_changed`, `admin.security.config_downgrade`, `admin.db.privilege_violation`, and `tenant_403`; `scrubber.py` fail-closed drop on error (`telemetry_scrubber_dropped_total`); `OBSERVABILITY_HMAC_KEY` pseudonymization; low-cardinality gated `/metrics`. | *Sprint 4–6 Verification Gates:* `test_observability_scrubber.py`, `test_security_audit_events.py`, `test_domain_purity.py` |

---

## 4. Assume Breach & Blast Radius Containment Scenarios

Controls are designed assuming an individual layer can be compromised, limiting lateral movement and impact:

| Breach Scenario | Automatic Containment (Built-In Blast Radius Limits) | Immediate Operational Response |
| :--- | :--- | :--- |
| **A. Stolen `X-API-Key` for `tenant_a`** | Access is strictly confined to `tenant_a` and `public_law`; attempts to query `tenant_b` fail with `403`. `InMemoryRateLimiter` caps request volume and upstream LLM spend. `clausecheck_audit_ro` prevents any DB mutation. | Revoke and rotate only `tenant_a`'s key in `AUDIT_API_KEYS_JSON` (no impact on other tenants); inspect structured JSON logs, `tenant_403` SIEM audit events (`ADR-0006`), and `auth_failures_total` / `rate_limited_total` counters for anomalous patterns. |
| **B. FastAPI Container Compromise (RCE / Dependency CVE)** | Container runs as a dedicated non-root `USER` with patched Debian runtime packages, no build tools, and no `.env`/`.git` files. Under **Zero-Persistence**, no historical customer repositories exist on disk or in PostgreSQL to exfiltrate. Database access via `clausecheck_audit_ro` is strictly read-only, preventing corpus poisoning or deletion. | Isolate and terminate the container; inspect off-host append-only SIEM logs & PostgreSQL `pgaudit` records (`admin.db.privilege_violation`); rotate `AUDIT_DATABASE_URL`, `GOOGLE_API_KEY` / `GROQ_API_KEY`, telemetry keys, and affected tenant API keys; audit root cause via `pip-audit` and Trivy before redeploying. |
| **C. Partial Prompt-Injection Bypass Manipulating LLM Output** | The LLM has zero tool-execution, shell, network, or DB write capabilities—it returns structured JSON (`AuditLLMOutput`) only. It cannot clear deterministic pre-filter `needs_human_review=True` flags, and any fabricated or malformed citation is dropped by `verify_candidate_findings()` (fail-closed), forcing human review. | Inspect `prompt_breakout_neutralized_total` and `citation_rejected_total` metrics (and `ADR-0006` intrusion alerts); capture the evasion pattern synthetically (without logging customer secrets) and add a regression test in `tests/unit/test_prompt_guardrail.py`. |
| **D. Accidental Secret Emission in Logs or Error Path** | `LogRedactionFilter` masks API keys, `Bearer`/`X-API-Key` headers, and credentialed DB URIs before JSON emission; FastAPI `5xx` handlers strip internal exception messages and tracebacks. | If a real credential was exposed outside redacted channels, rotate only the affected secret scope immediately and purge the impacted log sink segment. |
| **E. Unintended Customer Code Exposure to External LLM** | €0 AST pre-filtering avoids invoking LLMs on non-AI repositories; `max_code_chars` and `max_untrusted_chars` bound transmitted context; `.env` files are rejected prior to scanning. | Switch `LLM_PROVIDER=ollama` (local inference) or an enterprise endpoint with verified Zero Data Retention; if personal data was exposed, evaluate GDPR breach notification obligations (72-hour window). |
| **F. Privileged / Admin Tampering or Telemetry Collector Compromise** *(Planned `ADR-0006`)* | Off-host append-only WORM/SIEM records prevent an attacker on the app host from erasing `admin.*` traces (`admin.corpus.*`, `admin.auth.keys_changed`, `admin.security.config_downgrade`); `scrubber.py` strips source code, `internal_policy` text, and secrets before telemetry leaves the process and drops events fail-closed on scrubber errors. | Alert on P1 `admin.*` events or `telemetry_scrubber_dropped_total > 0`; verify `normative_chunks` against Git-versioned seed YAML corpus; rotate `AUDIT_API_KEYS_JSON`, `OBSERVABILITY_HMAC_KEY`, `SENTRY_DSN`, and collector credentials independently. |

---

## 5. Independent Secret Rotation & Corpus Recovery Posture

- **Scoped Independent Rotation:** Tenant API keys (`AUDIT_API_KEYS_JSON`), LLM provider keys (`GOOGLE_API_KEY`, `GROQ_API_KEY`), database credentials (`clausecheck_audit_ro` vs `clausecheck_ingest`), and observability/pseudonymization secrets (`SENTRY_DSN`, `LANGFUSE_SECRET_KEY`, `LANGSMITH_API_KEY`, `OBSERVABILITY_HMAC_KEY`) are decoupled so any single credential can be rotated via environment/secret-manager reload without rotating unrelated secrets or taking down unaffected tenants.
- **Corpus Recovery:** Public normative provisions (`data/legal_corpus/public/`) are version-controlled in Git and idempotently re-ingestable. For production deployments storing private `internal_policy` records, encrypted off-host PostgreSQL backups must be maintained separately from the `clausecheck_ingest` runtime credentials.

---

## 6. Security Observability & Automated Verification

**Sprint 3 Baseline (Implemented):** Security telemetry is tracked in memory via `SecurityMetricsRegistry` (`src/infrastructure/observability/metrics.py`) and formatted via `LogRedactionFilter` (`src/infrastructure/logging.py`) without storing secrets or PII:
- `audit_requests_total`, `audit_short_circuited_total`
- `auth_failures_total`, `rate_limited_total`
- `prompt_breakout_neutralized_total`
- `citation_retries_total`, `citation_rejected_total`

**Sprints 4–6 Target (`ADR-0006`):** Extends the Sprint 3 baseline with `TelemetryPort`, `scrubber.py`, unsampled `security_audit.py` SIEM/WORM records (`admin.*`, `tenant_403` BOLA, `auth_401`/`rate_limit_429` spikes, `ast_dos`, `ssrf_blocked`), per-stage OTel latency histograms (`prefilter`, `rag_retrieve`, `xref_resolve`, `llm_audit`, `citation_verify`), and hardened Sentry alerting.

Every pull request and `sdd-verify` run must pass:
1. `uv run pytest tests/unit/test_domain_purity.py -v` (Hexagonal AST boundary enforcement)
2. `uv run ruff check .` and `uv run ruff format --check .`
3. `uv run mypy src`
4. `uv run bandit -c pyproject.toml -r src -ll` (SAST)
5. `uv run pip-audit --strict --skip-editable` (SCA against locked dependencies)
6. `uv run pytest -v` (unit + adversarial + PostgreSQL integration suites)
7. `uv run pytest tests/e2e -m e2e -v` (`tests/e2e/` covering CLI subprocess, RAG retrieval, and FastAPI + LangGraph live E2E surfaces)
8. Trivy container vulnerability scan (`HIGH,CRITICAL`) and `gitleaks` secret scan in `.github/workflows/ci.yml`

---

## 7. Planned Threat Model Extensions (Sprints 4–6)

As new delivery and operational surfaces are introduced in upcoming sprints, this threat model will be extended to cover:

- **Sprint 4 (`004-privacy-preserving-observability`, `ADR-0006`):**
  - `TelemetryPort` hexagonal isolation, fail-closed `scrubber.py` (dropping telemetry on scrubbing errors), and fail-open exporter resilience.
  - Unsampled `security_audit.py` (`admin.*` & intrusion signals), dedicated `OBSERVABILITY_HMAC_KEY` pseudonymization, gated `/metrics`, and OpenTelemetry/Sentry/LLM-tracing privacy verification gates.
- **Sprint 5 (`FastMCP` / `MCPServer` IDE Server, Transparency Generators & CI/CD SARIF — Implemented):**
  - Dual-transport trust boundary (`stdio` workspace confinement & `stderr`-only logs vs. remote `streamable_http` zero-filesystem & fail-closed auth), pure SARIF v2.1.0 & Art. 50/Model Card generators, and SHA-pinned CI workflow.
- **Sprint 6 (`006-cloud-auth-and-rag-eval`, `ADR-0008` — Implemented):**
  - **OAuth2/OIDC & Multi-Tenant Binding:** Asymmetric JWT/JWKS verification (`RS256`, `ES256`, `EdDSA` only; `alg=none` and HMAC confusion rejected) across FastAPI and remote MCP `streamable_http`, strict `tenant_id` claim binding (`403` `P1` `security.auth.tenant_mismatch`), trusted-proxy CIDR `X-Forwarded-For` validation, conditional `Strict-Transport-Security`, and per-tenant / pre-auth-IP `429` remote MCP rate limiting (`P2` `security.rate_limited`, `stdio` exempt).
  - **Off-Host SIEM/WORM, `P1`/`P2` Alerting & PostgreSQL `pgaudit`:** Bounded async SIEM shipping strictly post-`scrubber.py` (`https://` enforced outside loopback in `production`, fail-open delivery), `pgaudit.log = 'ddl,role,write'` with `pgaudit.log_parameter = off` (`deploy/postgres/postgresql.audit.conf`), and loopback-only `--profile langfuse`.
  - **Outbound Quota Governance & Adversarial Evals:** Infrastructure-only `AsyncOutboundRateLimiter` (RPM token bucket + jittered backoff) and 20-case Ragas evaluation dataset verifying prompt-injection, temporal, and multi-tenant isolation boundaries.
  - Local workspace path boundary enforcement in `FastMCP` tool invocations (preventing arbitrary host file reads outside the active repository root).
  - Integrity and secret-free output validation in generated Model Cards, EU AI Act Art. 50 Transparency Notices, and SARIF reports.
  - Least-privilege `GITHUB_TOKEN` permissions (`contents: read`, `security-events: write`) and fork-PR isolation in GitHub Actions workflows.
- **Sprint 6 (Production Cloud Deployment, Auth Hardening, SIEM/WORM & `pgaudit`):**
  - Network segmentation (private VPC/subnet for PostgreSQL and internal `/metrics`), TLS termination, external secret manager & auth hardening, PostgreSQL `pgaudit` / DDL logging, off-host append-only WORM/SIEM shipping, P1/P2 intrusion alerting, and self-hosted Langfuse `docker-compose` / cloud deployment.
