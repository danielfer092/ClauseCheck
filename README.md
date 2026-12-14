# ClauseCheck

**ClauseCheck** is a deterministic **Compliance-as-Code** copilot and requirements-to-code traceability auditor for regulated AI and software systems (EU AI Act 2024/1689, GDPR, AEPD guidelines, and internal corporate policies).

Built on a strict **Hexagonal Architecture** with **Spec-Driven Development (SDD)**, ClauseCheck combines zero-cost deterministic static analysis (AST & manifest inspection), bi-temporal hybrid legal retrieval (PostgreSQL + `pgvector` Reciprocal Rank Fusion), a stateful LangGraph compliance audit engine, and fail-closed deterministic citation grounding.

---

## Key Capabilities

- **Zero-Cost Deterministic Pre-Filter (`€0`):** Inspects Python source trees via AST (`ast.parse`), dependency manifests (`pyproject.toml`, `requirements.txt`), `ai-manifest.yaml`, and environment templates (`.env.example`, key names only) to short-circuit non-AI repositories at `€0` cost (`ADR-0004`) while preserving immutable `needs_human_review` flags.
- **Bi-Temporal Legal Corpus & Two-Pass Retrieval:** Stores normative chunks with effective dates (`valid_from`, `valid_until`) covering staggered EU AI Act applicability milestones, executes multi-query PostgreSQL + `pgvector` hybrid RRF search with top-K RRF selection prior to hierarchical sorting, and resolves cross-references across both the same norm and active `public_law` provisions.
- **Stateful LangGraph Audit Engine & Hierarchy Resolution:** Orchestrates pre-filter short-circuiting, retrieval, guardrails, structured LLM auditing (default `gemini-3.5-flash-lite`, plus Ollama and Groq adapters), and bounded self-correction while enforcing `EU_REGULATION > NATIONAL_LAW > OFFICIAL_GUIDELINE > INTERNAL_POLICY`.
- **Fail-Closed Deterministic Citation Grounding:** Validates every candidate finding (`chunk_id`, canonicalized `article_ref`, `valid_from`) against active retrieved chunks before accepting it into `AuditReport.findings`, quarantining ungrounded claims with `needs_human_review=True` (`ADR-0005`).
- **Pure Domain & Application Core:** `src/domain/` and `src/application/` enforce zero infrastructure/SDK coupling, verified automatically via AST purity tests (`ADR-0001`).

---

## Security & Architecture Baseline

- **OWASP LLM01 Random-Nonce XML Guardrails (`ADR-0005`):** Encapsulates untrusted repository prose, code excerpts, signals, and tags inside per-audit `>=128-bit` cryptographic random-nonce XML delimiters (`<untrusted_context_{nonce}>`, `<scanned_code_{nonce}>`) after stripping ASCII control characters and neutralizing tag breakouts.
- **Hardened FastAPI REST Surface:** Defaults to `ENVIRONMENT="production"` (disabling `/docs`, `/redoc`, `/openapi.json`), enforces constant-time `X-API-Key` tenant binding (`hmac.compare_digest`), sliding-window per-IP/tenant rate limiting (`429` + `Retry-After`), Zero-Trust `tenant_id` allowlist (`^[a-zA-Z0-9_-]{1,64}$`), ASCII control-character path rejection, AST DoS protection, 5 defensive HTTP security headers, and `LogRedactionFilter` JSON logging (`SecretStr`).
- **Least-Privilege Persistence & Hardened Container:** Separates `clausecheck_ingest` (`SELECT, INSERT, UPDATE`) from `clausecheck_audit_ro` (`SELECT` only) in `scripts/init-db.sql`, binds PostgreSQL to `127.0.0.1:5432` in `docker-compose.yml`, and ships a non-root multi-stage `Dockerfile` with OS security upgrades validated by Bandit, `pip-audit --strict --skip-editable`, Trivy (`HIGH,CRITICAL`), and Gitleaks.
- **Threat Model & ADRs:** Documented in [`docs/security/threat-model.md`](docs/security/threat-model.md) and [`docs/adr/0000-index.md`](docs/adr/0000-index.md).

---

## Architecture Overview

```text
src/
├── domain/                  # Pure entities, invariants, guardrails, citation rules & ports (Zero I/O)
│   ├── entities/            # NormativeChunk, AuditFinding, AuditReport, PrefilterAssessment
│   ├── ports/               # Repository, EmbeddingProvider, AuditorLLM, AuditEngine, Scanners
│   ├── services/            # CitationVerifier, PromptGuardrail, AuditRules, PrefilterEvaluator
│   └── exceptions.py        # Typed domain & security exceptions
├── application/             # Pure use cases & DTOs (Ingest, Pre-Filter, RunComplianceAudit)
└── infrastructure/          # LangGraphAuditEngine, PostgreSQL/pgvector, Gemini/Ollama/Groq, FastAPI, CLI
```

---

## Tech Stack

- **Language & Tooling:** Python 3.12+, `uv`, `ruff`, `mypy --strict`, `pytest`, `bandit`, `pip-audit`
- **Orchestration & API:** `langgraph`, `langchain-core`, `fastapi`, `uvicorn`, `httpx`, `tenacity`
- **Persistence & Vector Search:** PostgreSQL 16 + `pgvector` (768-dim embeddings + GIN FTS + RRF)
- **LLM & Embeddings:** `gemini-3.5-flash-lite` (default auditor), `gemini-embedding-001` (768-dim), plus Ollama and Groq adapters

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
  --approved-provider gemini

# Start hardened FastAPI server (requires AUDIT_API_KEYS_JSON in production mode)
uv run uvicorn infrastructure.entrypoints.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

HTTP endpoints exposed by the REST API:
- `GET /health` — Readiness probe returning sanitized service status without secrets.
- `POST /api/v1/audit` — Authenticated (`X-API-Key`) compliance audit accepting a `PrefilterAssessment` or bounded `inline_payload` (no server filesystem path scanning allowed).

---

## Verification & Quality Gates

```powershell
# Static analysis, formatting, strict typing (+ PEP 702 deprecations), and hexagonal purity
uv run ruff check .
uv run ruff format --check .
uv run mypy src --enable-error-code deprecated
uv run pytest tests/unit/test_domain_purity.py -v

# AppSec & dependency vulnerability scanning
uv run bandit -c pyproject.toml -r src -ll
uv run pip-audit --strict --skip-editable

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
- [ ] **Sprint 4 — IDE MCP Server, Transparency Generators & CI/CD Gates:** `FastMCP` local server, Model Cards / EU AI Act Art. 50 notices, SARIF export, and GitHub Actions PR integration.
- [ ] **Sprint 5 — Evaluation, Cloud Telemetry & Deployment:** Ragas benchmark suite, cloud observability, and production deployment hardening.
