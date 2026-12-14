# ClauseCheck Security Threat Model

- **Methodology:** Microsoft SDL (STRIDE) + OWASP Top 10 for LLM Applications + OWASP API Security Top 10
- **Scope:** System-wide living threat model — Baseline covering Sprints 1–3 (Legal Ingestion CLI/PDF/YAML, Static AST & Manifest Pre-Filter, LangGraph Audit Engine, FastAPI REST API, Audit CLI, PostgreSQL/`pgvector` Persistence, Container Packaging, and CI/CD Pipeline, verified via unit, integration, and E2E test suites), with planned extensions for Sprint 4 (`FastMCP` IDE Server, SARIF, CI/CD PR Gates) and Sprint 5 (Cloud Deployment & Telemetry)
- **Last Updated:** 2026-12-13
- **Architectural Reference:** [ADR-0005: Random-Nonce XML Guardrails and Fail-Closed Citation Grounding](../adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)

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
```

| Boundary ID | Crossing | Trust Assumption | Primary Controls |
| :--- | :--- | :--- | :--- |
| **TB-1** | External Client -> FastAPI API | Client is untrusted; may spoof `tenant_id`, send oversized payloads, or attempt path traversal. | `ApiKeyAuthenticator` (`hmac.compare_digest`), `InMemoryRateLimiter`, `validate_tenant_id`, `extra="forbid"`, HTTP `413` ceilings, `SecurityHeadersMiddleware`. |
| **TB-2** | Inline Payload -> Static Scanner | Submitted Python/YAML/README files may contain deeply nested AST bombs, unsafe YAML tags, or `.env` secrets. | `InlineFileArtifact` POSIX path & `.env` rejection, `yaml.safe_load`, defensive catch of `(SyntaxError, ValueError, RecursionError, MemoryError)` in `InMemoryArtifactScanner`. |
| **TB-3** | Audit Engine -> PostgreSQL | Adapter bugs or compromised API workers must not read cross-tenant rows or modify normative data. | Parameterized SQLAlchemy CTEs, `validate_chunk_scope` defense-in-depth, least-privilege `clausecheck_audit_ro` (`SELECT` only), loopback binding `127.0.0.1:5432`. |
| **TB-4** | Untrusted Text -> LLM Provider | Repository text may carry indirect prompt injections; upstream LLM may suffer transient outages or malformed responses. | `PromptGuardrail` (>=128-bit random-nonce XML tags, breakout neutralization, char caps), `http`/`https` URL validation, granular `httpx.Timeout`, `tenacity` retries. |
| **TB-5** | LLM Output -> `AuditReport` | LLM output is untrusted and prone to citation hallucination or attempting to clear escalation flags. | Strict Pydantic v2 `AuditLLMOutput`, deterministic `verify_finding_citation`, bounded retry loop, fail-closed `AuditReport` validator, immutable `needs_human_review`. |

---

## 2. Critical Assets Matrix

### Non-Negotiable Data Handling Invariant: Client Code Zero-Persistence
Client source code, manifests, docstrings, and `README.md` excerpts supplied in `InlineRepositoryPayload`, `code_excerpts`, and `UntrustedContext` are processed **strictly in memory**. They must not be written to local container disk, stored in PostgreSQL, or emitted into structured logs or HTTP error responses.

| Asset | Primary Security Properties | Impact if Compromised | Primary Controls in ClauseCheck |
| :--- | :--- | :--- | :--- |
| **Client Source Code & Manifests** (`InlineRepositoryPayload`, `code_excerpts`, `UntrustedContext`) | Confidentiality | Intellectual property leakage, contractual breach, or exposure of embedded personal data. | **Zero-Persistence** (in-memory `InMemoryArtifactScanner`, zero disk/DB/log storage), `.env` exclusion, €0 AST pre-filter avoiding unnecessary LLM calls, per-section truncation ceilings. |
| **Multi-Tenant Internal Policies** (`normative_chunks` where `source_type = 'internal_policy'`) | Confidentiality & Integrity | Cross-tenant disclosure of proprietary governance rules or tampering with compliance controls. | `X-API-Key` bound to `tenant_id` (`403` on mismatch), `validate_tenant_id` allowlist, PostgreSQL CTE tenant filter, `validate_chunk_scope` defense-in-depth, `clausecheck_audit_ro` read-only DB role. |
| **Audit Verdict & Citation Integrity** (`AuditReport`, `citation_verified`, `needs_human_review`) | Integrity | False negatives from prompt injection or hallucinated legal articles leading to non-compliant deployments (EU AI Act / GDPR). | Random-nonce XML `PromptGuardrail`, immutable `needs_human_review` propagation, deterministic `verify_finding_citation`, fail-closed `AuditReport` invariant ([ADR-0005](../adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)). |
| **Credentials & Secrets** (`AUDIT_API_KEYS_JSON`, `GOOGLE_API_KEY`, `GROQ_API_KEY`, DB URIs) | Confidentiality | Tenant impersonation, financial DoS via upstream LLM abuse, or unauthorized DB access. | `SecretStr`, `LogRedactionFilter`, constant-time `hmac.compare_digest`, `.dockerignore` excluding `.env*`, `gitleaks` in CI, non-hardcoded `NOLOGIN` DB roles in `init-db.sql`. |
| **Public Normative Corpus** (`source_type = 'public_law'`: EU AI Act, GDPR, guidelines) | Integrity & Availability | Data poisoning or deletion corrupts or halts compliance audits across all tenants. | Role separation (`clausecheck_audit_ro` has `SELECT` only; only `clausecheck_ingest` can `INSERT`/`UPDATE`, with no `DELETE` or DDL), version-controlled seed YAML corpus in Git. |

---

## 3. Threat & Mitigation Matrix (STRIDE + OWASP LLM / API)

| ID | Category | Threat Scenario | Implemented Mitigation | Verification Target |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **T / OWASP LLM01** | Indirect prompt injection in `README.md`, docstrings, or comments attempts to close delimiters (`</scanned_code>`) and suppress findings. | `PromptGuardrail` generates >=128-bit random hex nonce per audit, strips control chars, neutralizes breakout tags and echoed nonces, isolates untrusted text inside `<untrusted_context_{nonce}>` / `<scanned_code_{nonce}>`, and preserves pre-filter `needs_human_review=True` immutably. | `tests/unit/test_prompt_guardrail.py`, `tests/unit/test_langgraph_audit_engine.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-02** | **T / OWASP LLM09** | Auditor LLM hallucinates a `chunk_id`, cites an expired/future `version_date`, or invents an article reference. | `verify_candidate_findings()` validates every candidate against active retrieved chunks; bounded self-correction (`max_citation_retries=2`); fail-closed quarantine excludes unverified findings from `AuditReport.findings` and sets `needs_human_review=True`. | `tests/unit/test_audit_entities.py`, `tests/unit/test_audit_rules.py`, `tests/unit/test_langgraph_audit_engine.py` |
| **T-03** | **S & I / OWASP API1 & API2** | Attacker calls `POST /api/v1/audit` without a valid key or uses `tenant_a`'s key to query `tenant_b` (`BOLA`) or injects malformed `tenant_id` (`../admin`). | `validate_tenant_id` enforces `^[a-zA-Z0-9_-]{1,64}$` across HTTP/App/DB; `ApiKeyAuthenticator` uses `hmac.compare_digest` (`401` invalid/missing, `403` tenant mismatch, `503` fail-closed if unconfigured in `production`). | `tests/unit/test_audit_api_security.py`, `tests/unit/test_repository_input_validation.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-04** | **I / Path Traversal** | HTTP client passes a `repository_path` field or `../../etc/passwd` inside `InlineFileArtifact.path` to read host files. | `AuditHttpRequest` omits `repository_path` with `extra="forbid"` (`422`); `InlineFileArtifact` rejects absolute paths, Windows drives, NUL bytes, `..` segments, and real `.env` files; `InMemoryArtifactScanner` performs zero disk I/O. | `tests/unit/test_audit_entities.py`, `tests/unit/test_in_memory_artifact_scanner.py`, `tests/unit/test_audit_api.py` |
| **T-05** | **D / OWASP API4** | Attacker sends deeply nested Python source (`((((...))))`) to crash `ast.parse()` (AST DoS), oversized payloads, or floods `POST /api/v1/audit` to exhaust LLM quota. | `InMemoryArtifactScanner` catches `(SyntaxError, ValueError, RecursionError, MemoryError)` as scan warnings; API enforces file count and byte ceilings (`413`); `InMemoryRateLimiter` enforces per-IP/tenant sliding windows (`429` + `Retry-After`). | `tests/unit/test_in_memory_artifact_scanner.py`, `tests/unit/test_audit_api.py`, `tests/unit/test_audit_api_security.py` |
| **T-06** | **I / OWASP LLM06 & A09** | API keys, `Bearer` tokens, `X-API-Key`, stack traces, or credentialed PostgreSQL URIs leak into logs or `5xx` HTTP responses. | `SecretStr` in config, `LogRedactionFilter` in `src/infrastructure/logging.py`, sanitized `ErrorResponse` on `502`/`503`, `ENVIRONMENT="production"` disabling `/docs`/`/redoc`/`/openapi.json`, and 5 defensive HTTP security headers. | `tests/unit/test_logging_and_metrics.py`, `tests/unit/test_audit_api.py`, `tests/unit/test_compliance_auditor_llms.py`, `tests/e2e/test_compliance_audit_e2e.py` |
| **T-07** | **E / Least Privilege** | Compromised API process attempts to `INSERT`, `UPDATE`, `DELETE`, or `DROP` rows in `normative_chunks`, or accesses PostgreSQL from the LAN. | `scripts/init-db.sql` revokes `PUBLIC` grants and separates `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) from `clausecheck_audit_ro` (`SELECT` only); `docker-compose.yml` binds `127.0.0.1:5432:5432`; `Dockerfile` runs as non-root `USER`. | `tests/unit/test_persistence_config_and_mapping.py`, `tests/unit/test_container_and_ci_security.py`, `tests/integration/test_audit_engine_postgres.py` |
| **T-08** | **T / SSRF & Supply Chain** | Misconfigured `OLLAMA_BASE_URL` targets non-HTTP schemes (`file://`, `ftp://`), or vulnerable Python/container dependencies enter production. | `LLMSettings` restricts `ollama_base_url` to `http`/`https` with non-empty hostname and granular `httpx.Timeout`; locked `uv.lock` builds; CI enforces `bandit -c pyproject.toml -r src -ll`, `pip-audit --strict --skip-editable`, and Trivy (`HIGH,CRITICAL`). | `tests/unit/test_compliance_auditor_llms.py`, `tests/unit/test_container_and_ci_security.py`, `.github/workflows/ci.yml` |

---

## 4. Assume Breach & Blast Radius Containment Scenarios

Controls are designed assuming an individual layer can be compromised, limiting lateral movement and impact:

| Breach Scenario | Automatic Containment (Built-In Blast Radius Limits) | Immediate Operational Response |
| :--- | :--- | :--- |
| **A. Stolen `X-API-Key` for `tenant_a`** | Access is strictly confined to `tenant_a` and `public_law`; attempts to query `tenant_b` fail with `403`. `InMemoryRateLimiter` caps request volume and upstream LLM spend. `clausecheck_audit_ro` prevents any DB mutation. | Revoke and rotate only `tenant_a`'s key in `AUDIT_API_KEYS_JSON` (no impact on other tenants); inspect structured JSON logs and `auth_failures_total` / `rate_limited_total` counters for anomalous patterns. |
| **B. FastAPI Container Compromise (RCE / Dependency CVE)** | Container runs as a dedicated non-root `USER` with no build tools and no `.env`/`.git` files. Under **Zero-Persistence**, no historical customer repositories exist on disk or in PostgreSQL to exfiltrate. Database access via `clausecheck_audit_ro` is strictly read-only, preventing corpus poisoning or deletion. | Isolate and terminate the container; rotate `AUDIT_DATABASE_URL`, `GOOGLE_API_KEY` / `GROQ_API_KEY`, and affected tenant API keys; audit root cause via `pip-audit` and Trivy before redeploying. |
| **C. Partial Prompt-Injection Bypass Manipulating LLM Output** | The LLM has zero tool-execution, shell, network, or DB write capabilities—it returns structured JSON (`AuditLLMOutput`) only. It cannot clear deterministic pre-filter `needs_human_review=True` flags, and any fabricated citation is dropped by `verify_candidate_findings()` (fail-closed), forcing human review. | Inspect `prompt_breakout_neutralized_total` and `citation_rejected_total` metrics; capture the evasion pattern (without logging customer secrets) and add a regression test in `tests/unit/test_prompt_guardrail.py`. |
| **D. Accidental Secret Emission in Logs or Error Path** | `LogRedactionFilter` masks API keys, `Bearer`/`X-API-Key` headers, and credentialed DB URIs before JSON emission; FastAPI `5xx` handlers strip internal exception messages and tracebacks. | If a real credential was exposed outside redacted channels, rotate only the affected secret scope immediately and purge the impacted log sink segment. |
| **E. Unintended Customer Code Exposure to External LLM** | €0 AST pre-filtering avoids invoking LLMs on non-AI repositories; `max_code_chars` and `max_untrusted_chars` bound transmitted context; `.env` files are rejected prior to scanning. | Switch `LLM_PROVIDER=ollama` (local inference) or an enterprise endpoint with verified Zero Data Retention; if personal data was exposed, evaluate GDPR breach notification obligations (72-hour window). |

---

## 5. Independent Secret Rotation & Corpus Recovery Posture

- **Scoped Independent Rotation:** Tenant API keys (`AUDIT_API_KEYS_JSON`), LLM provider keys (`GOOGLE_API_KEY`, `GROQ_API_KEY`), and database credentials (`clausecheck_audit_ro` vs `clausecheck_ingest`) are decoupled so any single credential can be rotated via environment/secret-manager reload without rotating unrelated secrets or taking down unaffected tenants.
- **Corpus Recovery:** Public normative provisions (`data/legal_corpus/public/`) are version-controlled in Git and idempotently re-ingestable. For production deployments storing private `internal_policy` records, encrypted off-host PostgreSQL backups must be maintained separately from the `clausecheck_ingest` runtime credentials.

---

## 6. Security Observability & Automated Verification

Security telemetry is tracked in memory via `SecurityMetricsRegistry` (`src/infrastructure/observability/metrics.py`) without storing secrets or PII:
- `audit_requests_total`, `audit_short_circuited_total`
- `auth_failures_total`, `rate_limited_total`
- `prompt_breakout_neutralized_total`
- `citation_retries_total`, `citation_rejected_total`

Every pull request and `sdd-verify` run must pass:
1. `uv run pytest tests/unit/test_domain_purity.py -v` (Hexagonal AST boundary enforcement)
2. `uv run ruff check .` and `uv run ruff format --check .`
3. `uv run mypy src`
4. `uv run bandit -c pyproject.toml -r src -ll` (SAST)
5. `uv run pip-audit --strict --skip-editable` (SCA against locked dependencies)
6. `uv run pytest -v` (unit + adversarial + PostgreSQL integration suites)
7. `uv run pytest tests/e2e -m e2e -v` (`tests/e2e/` covering CLI subprocess, RAG retrieval, and FastAPI + LangGraph live E2E surfaces)
8. Trivy container vulnerability scan (`HIGH,CRITICAL`) and `gitleaks` secret scan in `.github/workflows/ci.yml`

## 7. Planned Threat Model Extensions (Sprints 4–5)

As new delivery and operational surfaces are introduced in upcoming sprints, this threat model will be extended to cover:

- **Sprint 4 (`FastMCP` IDE Server, Transparency Generators & CI/CD):**
  - Local workspace path boundary enforcement in `FastMCP` tool invocations (preventing arbitrary host file reads outside the active repository root).
  - Integrity and secret-free output validation in generated Model Cards, EU AI Act Art. 50 Transparency Notices, and SARIF reports.
  - Least-privilege `GITHUB_TOKEN` permissions (`contents: read`, `security-events: write`) and fork-PR isolation in GitHub Actions workflows.
- **Sprint 5 (Production Cloud Deployment & Telemetry):**
  - Network segmentation (private VPC/subnet for PostgreSQL), TLS termination, external secret manager integration, and PII-free telemetry export to LangSmith/Sentry.