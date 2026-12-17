# ClauseCheck

**ClauseCheck** is a deterministic **Compliance-as-Code** copilot and requirements-to-code traceability auditor for regulated AI and software systems (EU AI Act 2024/1689, GDPR, AEPD guidelines, and internal corporate policies).

Built on a strict **Hexagonal Architecture** with **Spec-Driven Development (SDD)**, ClauseCheck combines zero-cost deterministic static analysis (AST & manifest inspection), bi-temporal hybrid legal retrieval (PostgreSQL + `pgvector` Reciprocal Rank Fusion), a stateful LangGraph compliance audit engine, and fail-closed deterministic citation grounding.

---

## Key Capabilities

- **Zero-Cost Deterministic Pre-Filter & Fail-Closed Coverage (`€0`, `ADR-0004`, `ADR-0009`):** Inspects Python source trees via AST (`ast.parse`) with PEP 263 `tokenize.open()` decoding, `pyvenv.cfg`-verified pruning of `env`/`venv`/`.venv`, fail-closed `EXCLUDED_DIR_WITH_CODE` warnings on `build`/`dist`, monorepo manifest discovery (`pyproject.toml`, `ai-manifest.yaml`, `requirements*.txt` with traversal-/cycle-safe `-r` resolution, `package.json` AI/biometric SDKs, and `.env.example` keys only), bounded fixed-point AST obfuscation detection (`exec`/`eval`/`getattr`/factories), and sanitized HTTP Shadow AI endpoint detection (`scheme://host/path`). Unconditionally escalates `needs_human_review=True` on incomplete scan coverage while preserving `€0` short-circuiting (`requires_llm_audit=False` when `signals == []`), prevents alphabetical query starvation via risk-prioritized retrieval queries, and supplies bounded `--force-llm` fallback source excerpts (`SourceExcerptExtractor`) sandboxed inside `<scanned_code_{nonce}>`.
- **Bi-Temporal Legal Corpus & Two-Pass Retrieval:** Stores normative chunks with effective dates (`valid_from`, `valid_until`) covering staggered EU AI Act applicability milestones, executes multi-query PostgreSQL + `pgvector` hybrid RRF search with top-K RRF selection prior to hierarchical sorting, and resolves cross-references across both the same norm and active `public_law` provisions.
- **Stateful LangGraph Audit Engine & Hierarchy Resolution:** Orchestrates pre-filter short-circuiting, retrieval, guardrails, structured LLM auditing (default `gemini-3.5-flash-lite`, plus Ollama and Groq adapters), and bounded self-correction while enforcing `EU_REGULATION > NATIONAL_LAW > OFFICIAL_GUIDELINE > INTERNAL_POLICY`.
- **Fail-Closed Deterministic Citation Grounding:** Validates every candidate finding (`chunk_id`, canonicalized `article_ref`, `valid_from`) against active retrieved chunks before accepting it into `AuditReport.findings`, quarantining ungrounded claims with `needs_human_review=True` (`ADR-0005`).
- **Privacy-Preserving Observability, SIEM/WORM & `pgaudit` (`ADR-0006`, `ADR-0008`):** Exposes a pure domain `TelemetryPort` composed via a single 3-mode `.env` factory (Mode 0 Off default, Mode 1 Local self-hosted OTel/Langfuse stack, Mode 2 managed SaaS), protected by a fail-closed privacy scrubber, `P1`/`P2`-classified `SecurityAuditEvent` JSON emission with bounded off-host SIEM/WORM shipping, and PostgreSQL `pgaudit` DDL/role auditing.
- **Cloud OAuth2/OIDC Identity, Remote MCP & LLMOps Evaluation (`ADR-0007`, `ADR-0008`):** Exposes 4 high-level snapshot/lookup tools on `MCPServer` (`mcp>=2.0`, local `stdio` + remote `streamable_http` secured via OAuth2/OIDC JWKS verification, strict tenant-claim binding, and per-tenant `429` rate limiting), pure OASIS **SARIF v2.1.0** export, **Model Cards**, **EU AI Act Article 50 Transparency Notices**, reusable GitHub Actions (`compliance-gate.yml`), proactive outbound LLM/Embeddings RPM throttling, and a 20-case Ragas evaluation suite.
- **Pure Domain & Application Core:** `src/domain/` and `src/application/` enforce zero infrastructure/SDK coupling, verified automatically via AST purity tests (`ADR-0001`).

---

## Security & Architecture Baseline

- **OWASP LLM01 Random-Nonce XML Guardrails (`ADR-0005`):** Encapsulates untrusted repository prose, code excerpts, signals, and tags inside per-audit `>=128-bit` cryptographic random-nonce XML delimiters (`<untrusted_context_{nonce}>`, `<scanned_code_{nonce}>`) after stripping ASCII control characters and neutralizing tag breakouts.
- **Hardened Cloud FastAPI & Remote MCP Surface (`ADR-0007`, `ADR-0008`):** Defaults to `ENVIRONMENT="production"` (disabling `/docs`, `/redoc`, `/openapi.json` and enforcing `Strict-Transport-Security`), supports both constant-time `X-API-Key` (`hmac.compare_digest`) and asymmetric OAuth2/OIDC JWT/JWKS (`RS256`/`ES256`/`EdDSA`) authentication with strict `tenant_id` claim binding (`403` `P1` on mismatch), trusted-proxy `X-Forwarded-For` CIDR allowlisting, per-IP/tenant `429` rate limiting across FastAPI and remote MCP `streamable_http` (keeping local `stdio` unthrottled), Zero-Trust `tenant_id` allowlist (`^[a-zA-Z0-9_-]{1,64}$`), ASCII control-character rejection, AST DoS protection, and `LogRedactionFilter` unified with `scrubber.py` (`SecretStr`).
- **Fail-Closed Telemetry Privacy, Off-Host SIEM & `pgaudit` (`ADR-0006`, `ADR-0008`):** Strips credentials, quoted JSON/env secrets, `<untrusted_context_*>` / `<scanned_code_*>` XML blocks, and `internal_policy` text before export (dropping payloads fail-closed on scrubber errors), enforces anti-SSRF URL validation and production `https://` rules in `ObservabilitySettings` and `OidcAuthSettings`, pseudonymizes tenant/actor/IP identifiers via dedicated `OBSERVABILITY_HMAC_KEY`, classifies audit records into `P1`/`P2`/`P3`/`NONE`, ships off-host SIEM/WORM records fail-open via a bounded retry queue, and enables PostgreSQL `pgaudit` (`pgaudit.log = 'ddl,role,write'`, `pgaudit.log_parameter = off`).
- **MCP Dual-Transport Trust Boundary & Artifact Hardening (`ADR-0007`):** Enforces `stderr`-only logs and `SecurityAuditEmitter` under `stdio` (preserving pure JSON-RPC `stdout`), confines local `repository_path` to `MCP_ALLOWED_ROOT`, forbids server-side `repository_path` / disk writes on remote `streamable_http` (`P1` `security.mcp.remote_path_forbidden`), blocks unverified citations (`citation_verified=False`) from SARIF/Model Cards/Art. 50 notices, normalizes SARIF relative POSIX URIs, escapes HTML/Markdown/GitHub workflow commands, and persists CI artifacts prior to fail-closed exit code `2`.
- **Least-Privilege Persistence & Hardened Container:** Separates `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) from `clausecheck_audit_ro` (`SELECT` only) in `scripts/init-db.sql`, binds PostgreSQL and optional `observability` / `langfuse` Docker Compose profiles exclusively to `127.0.0.1`, isolates optional `ragas` evaluation in `[project.optional-dependencies] eval`, and ships a non-root multi-stage `Dockerfile` validated by Bandit, `pip-audit --strict --skip-editable`, Trivy (`HIGH,CRITICAL`), and Gitleaks.
- **Architecture Diagrams, Threat Model & ADRs:** Documented in [`docs/architecture/`](docs/architecture/), [`docs/security/threat-model.md`](docs/security/threat-model.md), and [`docs/adr/0000-index.md`](docs/adr/0000-index.md).

---

## Architecture Overview

```text
src/
├── domain/                  # Pure entities, invariants, guardrails, citation rules & ports (Zero I/O)
│   ├── entities/            # NormativeChunk, AuditFinding, AuditReport, PrefilterAssessment
│   ├── ports/               # Repository, EmbeddingProvider, AuditorLLM, AuditEngine, Scanners, SourceExcerptExtractor, TelemetryPort
│   ├── services/            # CitationVerifier, PromptGuardrail, AuditRules, PrefilterEvaluator
│   └── exceptions.py        # Typed domain & security exceptions
├── application/             # Pure use cases & DTOs (Ingest, Pre-Filter, RunComplianceAudit)
└── infrastructure/          # LangGraphAuditEngine, PostgreSQL/pgvector, Gemini/Ollama/Groq, FastAPI, CLI, Observability
```

---

## Tech Stack

- **Language & Tooling:** Python 3.12+, `uv`, `ruff`, `mypy --strict`, `pytest`, `bandit`, `pip-audit`
- **Orchestration, API & MCP:** `langgraph`, `langchain-core`, `fastapi`, `uvicorn`, `mcp` (`MCPServer`), `httpx`, `tenacity`
- **Persistence & Vector Search:** PostgreSQL 16 + `pgvector` (768-dim embeddings + GIN FTS + RRF)
- **LLM & Embeddings:** `gemini-3.5-flash-lite` (default auditor), `gemini-embedding-001` (768-dim), plus Ollama and Groq adapters
- **Observability & Auditing:** `opentelemetry-api`/`sdk`/`exporter-otlp-proto-http`, `prometheus-client`, `sentry-sdk`, `langfuse`, `langsmith` (all opt-in via `.env`, disabled externally by default)

---

## Quick Start & Usage

### Prerequisites
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Docker Desktop (for local PostgreSQL 16 + `pgvector`)
- A configured provider in `.env` (`GOOGLE_API_KEY`, `GROQ_API_KEY`, or local Ollama)

### 1. Environment & Database Setup
```powershell
# Start PostgreSQL 16 + pgvector (bound to 127.0.0.1:5432)
docker compose up -d

# Install runtime and dev/security dependencies
uv sync --extra dev

# Create local environment file and configure keys
Copy-Item .env.example .env
```

### 2. Ingest Legal Corpus
```powershell
$env:PYTHONPATH = "src"

# Ingest public regulatory corpus (EU AI Act, GDPR, AEPD)
uv run python -m infrastructure.entrypoints.cli.ingest --source data/legal_corpus/public

# Ingest tenant-scoped internal AI governance policy
uv run python -m infrastructure.entrypoints.cli.ingest `
  --source data/legal_corpus/templates/internal_ai_policy_sample.yaml `
  --tenant-id acme_corp
```

### 3. Run Compliance Audits (CLI & REST API)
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

# Start hardened FastAPI server (requires AUDIT_API_KEYS_JSON in production mode)
uv run uvicorn infrastructure.entrypoints.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

HTTP endpoints exposed by the REST API:
- `GET /health` — Readiness probe returning sanitized service status without secrets.
- `POST /api/v1/audit` — Authenticated (`X-API-Key`) compliance audit accepting a `PrefilterAssessment` or bounded `inline_payload` (no server filesystem path scanning allowed).
- `GET /metrics` — Registered only when `OBSERVABILITY_METRICS_ENABLED=true` (otherwise returns `404`). Exports low-cardinality Prometheus metrics (`clausecheck_audit_duration_seconds`, `clausecheck_stage_duration_seconds`, `clausecheck_audit_requests_total`, `clausecheck_http_errors_total`, `clausecheck_security_events_total`, `clausecheck_telemetry_scrubber_dropped_total`, `clausecheck_llm_tokens_total`); in `ENVIRONMENT="production"`, startup fails closed unless `OBSERVABILITY_METRICS_TOKEN` is set and requests must pass `Authorization: Bearer <token>`.

### 4. Privacy-Preserving Observability & Dependency Inventory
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
