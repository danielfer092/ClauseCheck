# ClauseCheck

**ClauseCheck** is a deterministic **Compliance-as-Code** copilot and requirements-to-code traceability auditor for regulated AI and software systems (EU AI Act 2024/1689, GDPR, AEPD guidelines, and internal corporate policies).

Built on a strict **Hexagonal Architecture** with **Spec-Driven Development (SDD)**, ClauseCheck combines zero-cost deterministic static analysis (AST & manifest inspection), bi-temporal hybrid legal retrieval (PostgreSQL + `pgvector` Reciprocal Rank Fusion), a stateful LangGraph compliance audit engine, and fail-closed deterministic citation grounding.

---

## Project Deliverables (TFM)

| Resource | Status / Link |
| --- | --- |
| **Source Code (GitHub)** | [github.com/danielfer092/ClauseCheck](https://github.com/danielfer092/ClauseCheck) |
| **Live Deployment (Playground & API)** | Playground: [danielfer092.github.io/ClauseCheck/playground/](https://danielfer092.github.io/ClauseCheck/playground/) · API Health: [clausecheck-e55x.onrender.com/health](https://clausecheck-e55x.onrender.com/health) *(Render free tier; first request after inactivity may take ~30–50 s to wake up)* |
| **Presentation Slides** | [docs/presentation/ClauseCheck-TFM.pptx](docs/presentation/ClauseCheck-TFM.pptx) |
| **Video Walkthrough** | [YouTube — ClauseCheck TFM Walkthrough (24 min, 1080p)](https://youtu.be/_FomhJg-_1c) |
| **Architecture, ADRs & Threat Model** | [`docs/architecture/`](docs/architecture/) · [`docs/adr/0000-index.md`](docs/adr/0000-index.md) · [`docs/security/threat-model.md`](docs/security/threat-model.md) · [`docs/audit-report-guide.md`](docs/audit-report-guide.md) |

---

## Key Capabilities

| Area | Capabilities |
| --- | --- |
| **Zero-Cost Pre-Filter & Fail-Closed Coverage** (`€0`, `ADR-0004`, `ADR-0009`) | Inspects Python ASTs (`ast.parse`) with PEP 263 `tokenize.open()` decoding, `pyvenv.cfg`-verified pruning of `env`/`venv`/`.venv`, and `EXCLUDED_DIR_WITH_CODE` warnings on `build`/`dist`. Discovers monorepo manifests (`pyproject.toml`, `ai-manifest.yaml`, `requirements*.txt` with traversal-/cycle-safe `-r` resolution, `package.json` AI/biometric SDKs, and `.env.example` keys only), detects bounded fixed-point AST obfuscation (`exec`/`eval`/`getattr`/factories) and sanitized HTTP Shadow AI endpoints (`scheme://host/path`), prioritizes queries to avoid alphabetical starvation, unconditionally escalates `needs_human_review=True` on incomplete coverage warnings while preserving `€0` short-circuiting (`requires_llm_audit=False` when `signals == []`), and supplies bounded `--force-llm` excerpts via `SourceExcerptExtractor` sandboxed inside `<scanned_code_{nonce}>`. |
| **Bi-Temporal Legal Corpus & Hybrid Retrieval** | Stores normative chunks with effective dates (`valid_from`, `valid_until`) covering staggered EU AI Act milestones, executes multi-query PostgreSQL + `pgvector` hybrid RRF search with top-K selection prior to hierarchical sorting, and resolves cross-references across both the same norm and active `public_law` provisions. |
| **Stateful LangGraph Audit & Legal Hierarchy** | Orchestrates pre-filter short-circuiting, retrieval, guardrails, structured LLM auditing (default `gemini-3.5-flash-lite`, plus Ollama and Groq adapters), and bounded self-correction while enforcing `EU_REGULATION > NATIONAL_LAW > OFFICIAL_GUIDELINE > INTERNAL_POLICY`. |
| **Fail-Closed Deterministic Citation Grounding** (`ADR-0005`) | Validates every candidate finding (`chunk_id`, canonicalized `article_ref`, `valid_from`) against active retrieved chunks before accepting it into `AuditReport.findings`, quarantining ungrounded claims with `needs_human_review=True`. |
| **IDE MCP Server, CI/CD Gates & Compliance Artifacts** (`ADR-0007`) | Exposes 4 high-level snapshot/lookup tools via `MCPServer` (`mcp>=2.0`, local `stdio` + remote `streamable_http`), generates OASIS **SARIF v2.1.0**, **Model Cards**, and **EU AI Act Article 50 Transparency Notices**, and ships a reusable GitHub Actions workflow (`compliance-gate.yml`). |
| **Cloud Identity, Privacy Observability & LLMOps Eval** (`ADR-0006`, `ADR-0008`) | Verifies OAuth2/OIDC JWT/JWKS tokens with strict `tenant_id` claim binding and per-tenant `429` rate limiting, configures telemetry via a 3-mode `.env` factory (`TelemetryPort`), scrubs credentials/policies fail-closed, ships `P1`/`P2` SIEM/WORM events, enables PostgreSQL `pgaudit`, throttles outbound LLM/Embeddings RPM, and includes a 20-case Ragas evaluation suite (`[eval]` extra). |
| **Pure Hexagonal Core** (`ADR-0001`) | `src/domain/` and `src/application/` enforce zero infrastructure/SDK coupling, verified automatically via AST purity tests. |

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Language & Quality / AppSec Tooling** | Python 3.12+, `uv`, `ruff`, `mypy --strict`, `pytest`, `bandit`, `pip-audit` |
| **Orchestration, API & MCP** | `langgraph`, `langchain-core`, `fastapi`, `uvicorn`, `mcp` (`MCPServer`), `httpx`, `tenacity` |
| **Persistence & Vector Search** | PostgreSQL 16 + `pgvector` (768-dim embeddings + GIN FTS + Reciprocal Rank Fusion) |
| **LLM & Embeddings** | `gemini-3.5-flash-lite` (default auditor), `gemini-embedding-001` (768-dim), plus Ollama and Groq adapters |
| **Observability & Security Auditing** | `opentelemetry-api`/`sdk`/`exporter-otlp-proto-http`, `prometheus-client`, `sentry-sdk`, `langfuse`, `langsmith` (all opt-in via `.env`, disabled externally by default), PostgreSQL `pgaudit` |
| **Evaluation, Containers & CI** | `ragas` (`[eval]` extra), Docker & Docker Compose (`observability` / `langfuse` profiles), GitHub Actions |

---

## Project Structure

```text
ClauseCheck/
├── .github/
│   ├── actions/clausecheck-audit/action.yml   # Composite CI audit action
│   └── workflows/                             # ci.yml & reusable compliance-gate.yml
├── data/
│   ├── eval/clausecheck_eval_20.yaml          # 20-case deterministic & Ragas evaluation benchmark
│   └── legal_corpus/
│       ├── public/                            # eu_ai_act_2024_1689.yaml, gdpr_2016_679.yaml, aepd_ai_guidelines.yaml
│       └── templates/                         # internal_ai_policy_sample.yaml
├── deploy/
│   ├── observability/                         # OTel Collector, Prometheus, Tempo, Loki, Grafana configs & alert rules
│   └── postgres/                              # Custom Postgres image + pgaudit config
├── docs/
│   ├── adr/                                   # Architecture Decision Records (0000-index.md .. 0009-*.md)
│   ├── architecture/                          # Mermaid diagrams for Hexagonal, Pipeline, MCP/OIDC & Observability
│   ├── mcp/                                   # Claude Code, Cursor/Antigravity, and OpenCode MCP templates
│   ├── security/threat-model.md               # System threat model
│   ├── presentation/                          # TFM slide deck (ClauseCheck-TFM.pptx)
│   └── audit-report-guide.md                  # Reference guide for every report field, flag, warning & exit code
├── scripts/
│   ├── init-db.sql                            # Schema, extensions, and least-privilege roles (ingest vs audit_ro)
│   └── generate_dependency_inventory.py       # Offline direct vs. transitive dependency audit
├── playground/                                # Zero-trust static web Playground (index.html, styles.css, app.js, favicon.svg) for GitHub Pages
├── specs/
│   ├── 000-master-spec.md                     # Master project specification
│   └── 001-* .. 008-*/                        # Per-sprint SDD specs, designs, tasks & state tracking
├── src/
│   ├── domain/                                # Pure entities, invariants, guardrails, citation rules & ports (Zero I/O)
│   │   ├── entities/                          # NormativeChunk, AuditFinding, AuditReport, PrefilterAssessment
│   │   ├── ports/                             # Repository, EmbeddingProvider, AuditorLLM, AuditEngine, Scanners, SourceExcerptExtractor, TelemetryPort
│   │   ├── services/                          # CitationVerifier, PromptGuardrail, AuditRules, PrefilterEvaluator
│   │   └── exceptions.py                      # Typed domain & security exceptions
│   ├── application/                           # Pure use cases & DTOs (Ingest, Pre-Filter, RunComplianceAudit)
│   └── infrastructure/                        # LangGraphAuditEngine, PostgreSQL/pgvector, Gemini/Ollama/Groq, FastAPI, CLI, MCP, Observability
├── tests/
│   ├── unit/                                  # Fast domain/application/scanner/AST purity tests
│   ├── integration/                           # PostgreSQL/pgvector integration tests
│   ├── e2e/                                   # Marked @pytest.mark.e2e full-stack CLI & FastAPI tests
│   └── evals/                                 # Ragas evaluation harness
├── .env.example                               # Safe environment template
├── docker-compose.yml                         # Loopback-bound PostgreSQL (+ observability / langfuse profiles)
├── Dockerfile                                 # Hardened non-root multi-stage container image
├── pyproject.toml                             # Project metadata, dependencies, Ruff, Mypy, Bandit & Pytest config
└── SECURITY.md                                # Vulnerability reporting & security policy
```

---

## Installation & Execution

### Prerequisites

- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Docker Desktop (for local PostgreSQL 16 + `pgvector`)
- A configured provider in `.env` (`GOOGLE_API_KEY`, `GROQ_API_KEY`, or local Ollama)

### 1. Environment & Database Setup

**Windows (PowerShell):**

```powershell
# Start PostgreSQL 16 + pgvector (bound to 127.0.0.1:5432)
docker compose up -d

# Install runtime and dev/security dependencies
uv sync --extra dev

# Create local environment file and configure keys
Copy-Item .env.example .env
```

**Linux / macOS (Bash/zsh):**

```bash
docker compose up -d
uv sync --extra dev
cp .env.example .env
```

### 2. Ingest Legal Corpus

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "src"

# Ingest public regulatory corpus (EU AI Act, GDPR, AEPD)
uv run python -m infrastructure.entrypoints.cli.ingest --source data/legal_corpus/public

# Ingest tenant-scoped internal AI governance policy
uv run python -m infrastructure.entrypoints.cli.ingest `
  --source data/legal_corpus/templates/internal_ai_policy_sample.yaml `
  --tenant-id acme_corp
```

**Linux / macOS (Bash/zsh):**

```bash
export PYTHONPATH=src

uv run python -m infrastructure.entrypoints.cli.ingest --source data/legal_corpus/public

uv run python -m infrastructure.entrypoints.cli.ingest \
  --source data/legal_corpus/templates/internal_ai_policy_sample.yaml \
  --tenant-id acme_corp
```

### 3. Run Compliance Audits (CLI, MCP & REST API)

**CLI & MCP (PowerShell):**

```powershell
$env:PYTHONPATH = "src"

# Zero-cost pre-filter CLI
uv run python -m infrastructure.entrypoints.cli.prefilter --repo . --approved-provider gemini

# Full local compliance audit CLI (short-circuits clean repos at €0; use --force-llm to force deep audit)
uv run python -m infrastructure.entrypoints.cli.audit `
  --tenant-id acme_corp `
  --repo . `
  --audit-date 2026-08-02 `
  --approved-provider gemini `
  --sarif-out clausecheck-results.sarif `
  --model-card-out clausecheck-model-card.md `
  --transparency-notice-out clausecheck-art50-notice.md `
  --pr-comment-out clausecheck-pr-summary.md `
  --fail-on-risk HIGH

# Start ClauseCheck MCPServer over stdio (for Claude Code, OpenCode, Cursor / Antigravity; see docs/mcp/)
$env:MCP_ALLOWED_ROOT = "."
uv run python -m infrastructure.entrypoints.mcp.server
```

**CLI & MCP (Linux / macOS):**

```bash
export PYTHONPATH=src

uv run python -m infrastructure.entrypoints.cli.prefilter --repo . --approved-provider gemini

uv run python -m infrastructure.entrypoints.cli.audit \
  --tenant-id acme_corp \
  --repo . \
  --audit-date 2026-08-02 \
  --approved-provider gemini \
  --sarif-out clausecheck-results.sarif \
  --model-card-out clausecheck-model-card.md \
  --transparency-notice-out clausecheck-art50-notice.md \
  --pr-comment-out clausecheck-pr-summary.md \
  --fail-on-risk HIGH

MCP_ALLOWED_ROOT=. uv run python -m infrastructure.entrypoints.mcp.server
```

**Start Hardened FastAPI Server:**

```bash
# Requires AUDIT_API_KEYS_JSON (or OIDC settings) in default ENVIRONMENT="production"
PYTHONPATH=src uv run uvicorn infrastructure.entrypoints.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

HTTP endpoints exposed by the REST API:
- `GET /health` — Readiness probe returning sanitized service status without secrets.
- `POST /api/v1/audit` — Authenticated (`X-API-Key` or OAuth2/OIDC `Authorization: Bearer <jwt>`) compliance audit accepting a `PrefilterAssessment` or bounded `inline_payload` (no server filesystem path scanning allowed).
- `GET /metrics` — Registered only when `OBSERVABILITY_METRICS_ENABLED=true` (otherwise returns `404`). Exports low-cardinality Prometheus metrics (`clausecheck_audit_duration_seconds`, `clausecheck_stage_duration_seconds`, `clausecheck_audit_requests_total`, `clausecheck_http_errors_total`, `clausecheck_security_events_total`, `clausecheck_telemetry_scrubber_dropped_total`, `clausecheck_llm_tokens_total`); in `ENVIRONMENT="production"`, startup fails closed unless `OBSERVABILITY_METRICS_TOKEN` is set and requests must pass `Authorization: Bearer <token>`.

### 4. Privacy-Preserving Observability & Evaluation

ClauseCheck selects its telemetry backend dynamically from `.env` (`ObservabilitySettings`):
- **Mode 0 — Off (Default):** Empty `OTEL_EXPORTER_OTLP_ENDPOINT` / `SENTRY_DSN`, `OBSERVABILITY_METRICS_ENABLED=false`, and `OBSERVABILITY_LLM_BACKEND="none"`. Zero outbound telemetry network sockets are opened, while unsampled `clausecheck.security.audit` JSON events still write locally to `stderr` (`SECURITY_AUDIT_STREAM=stderr`, keeping CLI JSON `stdout` clean, or optional rotating files confined to git-ignored `logs/` via `SECURITY_AUDIT_LOG_FILE`).
- **Mode 1 — Local Self-Hosted (`observability` profile):** Start OpenTelemetry Collector, Tempo, Prometheus, Loki, and Grafana bound strictly to `127.0.0.1` (`docker compose --profile observability up -d`) and point `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318` (plus optional `OBSERVABILITY_METRICS_ENABLED=true` or self-hosted `LANGFUSE_HOST=http://localhost:3001`).
- **Mode 2 — Cloud / SaaS & Hybrid:** Configure managed `https://` `OTEL_EXPORTER_OTLP_ENDPOINT`, `SENTRY_DSN`, and `OBSERVABILITY_LLM_BACKEND=langfuse|langsmith` (hybrid combinations supported; `production` rejects non-loopback plain `http://` targets).

```powershell
# Start optional loopback-only Mode 1 local observability or self-hosted Langfuse stacks
docker compose --profile observability up -d
docker compose --profile langfuse up -d

# Run offline 20-case deterministic evaluation (CI mode)
uv run pytest tests/unit/test_ragas_eval_offline.py -v

# Generate offline direct vs. transitive dependency inventory (written to git-ignored .local/)
uv run python scripts/generate_dependency_inventory.py
```

---

## Test Access & Credentials

ClauseCheck is a headless Compliance-as-Code **CLI, REST API, and MCP Server** — **it does not have an interactive username/password login UI**.

| Context | Configuration / Credential | Notes |
| --- | --- | --- |
| **Sample Tenant ID** | `acme_corp` | Seeded in step 2 with `data/legal_corpus/templates/internal_ai_policy_sample.yaml`. |
| **Local REST API Key (Demo Only)** | `AUDIT_API_KEYS_JSON={"demo-local-key":"acme_corp"}` | Local non-secret placeholder for `.env`; binds header `X-API-Key: demo-local-key` to `tenant_id: "acme_corp"` via constant-time `hmac.compare_digest`. Replace with strong generated keys outside local demos. |
| **Interactive Swagger UI (`/docs`)** | `ENVIRONMENT=development` | Disabled fail-closed in default `ENVIRONMENT=production`. Setting `ALLOW_DEV_UNAUTHENTICATED=true` (development only) bypasses `X-API-Key` for local experimentation. |
| **Cloud / Production Auth** | `OIDC_ENABLED=true` | Asymmetric OAuth2/OIDC JWT/JWKS verification with strict `tenant_id` claim binding (`ADR-0008`). |

### Verifying the REST API Locally

```bash
# 1. Health check (no auth required)
curl -s http://127.0.0.1:8000/health

# 2. Authenticated inline compliance audit (pass CLAUSECHECK_API_KEY in env, e.g. demo-local-key)
curl -s -X POST http://127.0.0.1:8000/api/v1/audit \
  -H "Content-Type: application/json" \
  -H "X-API-Key: ${CLAUSECHECK_API_KEY}" \
  -d '{
    "tenant_id": "acme_corp",
    "audit_date": "2026-08-02",
    "tenant_approved_providers": ["gemini"],
    "inline_payload": {
      "repository_name": "demo-repo",
      "files": [
        {
          "path": "app.py",
          "content": "import openai\n"
        }
      ]
    }
  }'
```

---

## Understanding Audit Reports & Flags

Every audit returns an immutable `AuditReport` with deterministic risk, grounding, and escalation flags. Full reference of all signals (`SignalCategory`, `SignalSource`), warning codes (`ScanWarningCode`), and `--fail-on-risk` exit codes: **[`docs/audit-report-guide.md`](docs/audit-report-guide.md)**.

| Flag / Field | Key Values | What It Means & Why It Fires |
| --- | --- | --- |
| `overall_risk_level` | `UNACCEPTABLE`, `HIGH`, `LIMITED`, `MINIMAL` | Highest severity among verified findings (`MINIMAL` when clean or short-circuited). |
| `short_circuited` | `true` / `false` | `true` when zero pre-filter signals were found and LLM invocation was skipped (`€0`). |
| `grounding_status` | `VERIFIED`, `PARTIAL`, `FAILED`, `SHORT_CIRCUITED` | Deterministic citation check result (`PARTIAL`/`FAILED` mean invalid LLM claims were quarantined). |
| `needs_human_review` | `true` / `false` | Fail-closed escalation flag (`ADR-0009`). Always inspect `escalation_reasons` to see the exact trigger(s) listed below. |
| `rejected_findings_count` | `int >= 0` | Candidate LLM findings dropped because their `chunk_id`, `article_ref`, or `valid_from` could not be verified. |
| CLI `--fail-on-risk` | Exit `0` vs `2` | Writes requested SARIF/Markdown artifacts first, then returns `2` when `overall_risk_level` meets or exceeds the threshold. |

### Why `needs_human_review = true` Fires (Check `escalation_reasons`)

| Trigger | What Is at Risk / Problem | Recommended Action |
| --- | --- | --- |
| **Dynamic imports (`DYNAMIC_IMPORT`)** | Runtime loading/execution (`__import__`, `importlib.import_module`, `exec`, `eval`, `getattr`) hides which libraries actually execute, so static AST coverage cannot prove compliance. | Manually inspect the flagged `source_file:line_number` and replace dynamic loading with explicit imports where possible. |
| **Missing functional intent context** | AI/high-risk signals exist, but ClauseCheck cannot determine *what the system is used for* (no `ai-manifest.yaml` `intended_purpose` and `< 40` non-whitespace README chars), which changes EU AI Act risk classification. | Add an `ai-manifest.yaml` declaring `intended_purpose` / `domain` or expand `README.md` with clear system purpose. |
| **Incomplete coverage warning (`ADR-0009`)** | At least one file was skipped or failed parsing (`DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`, `EXCLUDED_DIR_WITH_CODE`, `MALFORMED_MANIFEST`, `UNSAFE_YAML`). Even with `short_circuited = true`, unscanned code may still contain risk. | Inspect `prefilter_assessment.warnings[]` and fix encoding, file size, syntax, manifest, or symlink issues, then re-run. |
| **Quarantined citations (`rejected_findings_count > 0`)** | One or more candidate LLM findings cited a `chunk_id`, `article_ref`, or `valid_from` that did not match active retrieved chunks (`grounding_status` is `PARTIAL` or `FAILED`). | Inspect `verification_warnings[]` and `retrieved_provenance[]` and have a human reviewer verify the suspected code manually. |

---

## Security & Architecture Baseline

- **OWASP LLM01 Random-Nonce XML Guardrails (`ADR-0005`):** Encapsulates untrusted repository prose, code excerpts, signals, and tags inside per-audit `>=128-bit` cryptographic random-nonce XML delimiters (`<untrusted_context_{nonce}>`, `<scanned_code_{nonce}>`) after stripping ASCII control characters and neutralizing tag breakouts.
- **Hardened Cloud FastAPI & Remote MCP Surface (`ADR-0007`, `ADR-0008`):** Defaults to `ENVIRONMENT="production"` (disabling `/docs`, `/redoc`, `/openapi.json` and enforcing `Strict-Transport-Security`), supports both constant-time `X-API-Key` (`hmac.compare_digest`) and asymmetric OAuth2/OIDC JWT/JWKS (`RS256`/`ES256`/`EdDSA`) authentication with strict `tenant_id` claim binding (`403` `P1` on mismatch), strict allowlisted `CORS_ALLOWED_ORIGINS` (`allow_credentials=False`, HTTPS required off-loopback in production, wrapped inside `SecurityHeadersMiddleware`), trusted-proxy `X-Forwarded-For` CIDR allowlisting, per-IP/tenant `429` rate limiting across FastAPI and remote MCP `streamable_http` (keeping local `stdio` unthrottled), Zero-Trust `tenant_id` allowlist (`^[a-zA-Z0-9_-]{1,64}$`), ASCII control-character rejection, AST DoS protection, and `LogRedactionFilter` unified with `scrubber.py` (`SecretStr`).
- **Fail-Closed Telemetry Privacy, Off-Host SIEM & `pgaudit` (`ADR-0006`, `ADR-0008`):** Strips credentials, quoted JSON/env secrets, `<untrusted_context_*>` / `<scanned_code_*>` XML blocks, and `internal_policy` text before export (dropping payloads fail-closed on scrubber errors), enforces anti-SSRF URL validation and production `https://` rules in `ObservabilitySettings` and `OidcAuthSettings`, pseudonymizes tenant/actor/IP identifiers via dedicated `OBSERVABILITY_HMAC_KEY`, classifies audit records into `P1`/`P2`/`P3`/`NONE`, ships off-host SIEM/WORM records fail-open via a bounded retry queue, and enables PostgreSQL `pgaudit` (`pgaudit.log = 'ddl,role,write'`, `pgaudit.log_parameter = off`).
- **MCP Dual-Transport Trust Boundary & Artifact Hardening (`ADR-0007`):** Enforces `stderr`-only logs and `SecurityAuditEmitter` under `stdio` (preserving pure JSON-RPC `stdout`), confines local `repository_path` to `MCP_ALLOWED_ROOT`, forbids server-side `repository_path` / disk writes on remote `streamable_http` (`P1` `security.mcp.remote_path_forbidden`), blocks unverified citations (`citation_verified=False`) from SARIF/Model Cards/Art. 50 notices, normalizes SARIF relative POSIX URIs, escapes HTML/Markdown/GitHub workflow commands, and persists CI artifacts prior to fail-closed exit code `2`.
- **Least-Privilege Persistence & Hardened Container:** Separates `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) from `clausecheck_audit_ro` (`SELECT` only) in `scripts/init-db.sql` (resilient to `insufficient_privilege` on managed PostgreSQL), normalizes `asyncpg` / Neon TLS query parameters fail-closed without credential leakage (`DatabaseManager`), binds local PostgreSQL and optional `observability` / `langfuse` Docker Compose profiles exclusively to `127.0.0.1`, isolates optional `ragas` evaluation in `[project.optional-dependencies] eval`, and ships a non-root multi-stage dynamic-`PORT` `Dockerfile` validated by Bandit, `pip-audit --strict --skip-editable`, Trivy (`HIGH,CRITICAL`), and Gitleaks.
- **Architecture Diagrams, Threat Model & ADRs:** Documented in [`docs/architecture/`](docs/architecture/), [`docs/security/threat-model.md`](docs/security/threat-model.md), and [`docs/adr/0000-index.md`](docs/adr/0000-index.md).

---

## Verification & Quality Gates

```powershell
# Static analysis, formatting, strict typing (+ PEP 702 deprecations), and hexagonal purity
uv run ruff check .
uv run ruff format --check .
uv run mypy src --enable-error-code deprecated
uv run pytest tests/unit/test_domain_purity.py -v

# AppSec & dependency vulnerability scanning
uv lock --check
uv run bandit -c pyproject.toml -r src -ll
uv run pip-audit --strict --skip-editable

# Docker Compose validation (default, observability, and langfuse profiles)
docker compose config --quiet
docker compose --profile observability config --quiet
docker compose --profile langfuse config --quiet

# Unit + PostgreSQL integration suites (E2E excluded by default via pyproject.toml addopts)
uv run pytest -v

# Full End-to-End suite (CLI subprocesses, live PostgreSQL/pgvector RAG retrieval, FastAPI + LangGraph)
uv run pytest tests/e2e -m e2e -v
```

---

## Roadmap

- [x] **Sprint 1 (`001-domain-and-persistence`):** Pure domain entities, multi-tenant invariants, PostgreSQL/`pgvector` hybrid RRF search, and deterministic citation verifier.
- [x] **Sprint 2 (`002-ingestion-and-prefilter`):** Structural parser for EU AI Act / GDPR / AEPD / internal policies, 768-dim embedding adapter, and zero-cost AST + manifest repository scanner.
- [x] **Sprint 3 (`003-langgraph-audit-engine`):** Stateful LangGraph compliance audit engine, `ADR-0005` random-nonce XML guardrails, fail-closed citation grounding, hardened FastAPI/CLI surfaces, least-privilege DB roles, non-root container, and threat model.
- [x] **Sprint 4 (`004-privacy-preserving-observability`):** Privacy-preserving observability & security audit trail (`ADR-0006`) — `TelemetryPort`, 3-mode `.env` adapter factory, fail-closed `scrubber.py` unified with `logging.py`, unsampled `security_audit.py`, OpenTelemetry spans/low-cardinality metrics + protected `/metrics`, hardened Sentry, scrubbed Langfuse / LangSmith tracing, loopback `observability` Docker profile, and git-ignored dependency inventory.
- [x] **Sprint 5 (`005-mcp-server-and-sarif`) — IDE MCP Server, Transparency Generators & CI/CD Gates:** `MCPServer` (`mcp>=2.0`, `stdio` + remote `streamable_http` seam, `ADR-0007`), zero-friction `docs/mcp/` templates, pure OASIS SARIF v2.1.0 & Model Card / EU AI Act Art. 50 notice generators, CLI `--*-out` + `--fail-on-risk` gate, and hardened reusable GitHub Actions workflow (`compliance-gate.yml`).
- [x] **Sprint 6 (`006-cloud-auth-and-rag-eval`) — Cloud Deployment, Auth, Evaluation & Production Hardening:** OAuth2/OIDC JWT/JWKS verification & tenant binding across FastAPI and remote MCP `streamable_http` (`ADR-0008`), per-tenant remote MCP rate limiting (`stdio` exempt), off-host SIEM/WORM shipping with `P1`/`P2` alert rules, PostgreSQL `pgaudit` DDL/role logging, loopback `--profile langfuse` stack, proactive outbound LLM/Embeddings RPM rate limiter, 20-case Ragas evaluation suite (`[eval]` extra), and versioned `docs/architecture/` Mermaid diagrams.
- [x] **Sprint 7 (`007-prefilter-hardening-and-fail-closed`) — Pre-Filter Hardening & Fail-Closed Coverage (`ADR-0009`):** Unconditional fail-closed `needs_human_review=True` on incomplete coverage warnings decoupled from `€0` short-circuiting, PEP 263 `tokenize.open()` decoding, `pyvenv.cfg`-verified `env/` pruning and `EXCLUDED_DIR_WITH_CODE` warnings on `build`/`dist`, monorepo manifest discovery with traversal-/cycle-safe `-r` resolution and `package.json` AI/biometric SDK detection, risk-prioritized anti-starvation retrieval queries, bounded fixed-point AST obfuscation & sanitized HTTP Shadow AI detection, port-isolated `--force-llm` bounded code excerpt fallback (`SourceExcerptExtractor` -> `<scanned_code_{nonce}>`), and composite red-team unit + E2E regression suites.
- [x] **Sprint 8 (`008-cloud-demo-and-playground`) — Cloud Demo Hardening & Zero-Trust Web Playground:** Strict allowlisted `CORS_ALLOWED_ORIGINS` (`allow_credentials=False`, non-loopback HTTPS enforced in `production`, wrapped by `SecurityHeadersMiddleware`), fail-closed Neon/`asyncpg` TLS normalization without raw URI leakage (`prepare_asyncpg_connection_config`), `insufficient_privilege`-resilient `scripts/init-db.sql`, PaaS dynamic-`PORT` non-root `Dockerfile`, zero-dependency static `playground/` client (strict `<meta>` CSP without `unsafe-inline`, `textContent`-only DOM rendering, memory-only `X-API-Key`, and 3 `AuditHttpRequest` presets), plus unit AppSec and `@pytest.mark.e2e` CORS/auth regression suites.
