# ClauseCheck

**ClauseCheck** is a deterministic **Compliance-as-Code** copilot and requirements-to-code traceability auditor for regulated AI and software systems (EU AI Act 2024/1689, GDPR, AEPD guidelines, and internal corporate policies).

Built on a strict **Hexagonal Architecture** with **Spec-Driven Development (SDD)**, ClauseCheck combines zero-cost deterministic static analysis (AST & manifest inspection), bi-temporal hybrid legal retrieval (PostgreSQL + `pgvector` Reciprocal Rank Fusion), and grounded LLM auditing with deterministic citation verification.

---

## Key Capabilities

- **Zero-Cost Deterministic Pre-Filter (`€0`):** Inspects Python source trees via AST (`ast.parse`), dependency manifests (`pyproject.toml`, `requirements.txt`), and environment templates (`.env.example`, key names only) to detect high-risk AI libraries, Shadow AI usage, or missing functional context before invoking any LLM.
- **Bi-Temporal Legal Corpus & Hybrid Retrieval:** Stores normative chunks with granular effective dates (`valid_from`, `valid_until`)—including staggered EU AI Act applicability milestones (6, 12, 24, and 36 months)—and retrieves applicable clauses via PostgreSQL + `pgvector` cosine similarity combined with Full-Text Search (RRF), enforcing tenant and temporal isolation inside the candidate CTE.
- **Deterministic Citation Grounding:** Validates every normative citation emitted during an audit against retrieved legal sources (`NormativeChunk`) to prevent hallucinated articles or out-of-force provisions.
- **Pure Domain Core:** `src/domain/` has zero external dependencies and zero I/O (`os`, file system, network, or LLM SDKs), enforced automatically via AST purity tests.

---

## Architecture Overview

```text
src/
├── domain/                  # Pure business entities, invariants, citation verifier & ports (Zero I/O)
│   ├── entities/            # NormativeChunk, AuditFinding, RiskLevel, SourceType, HierarchyLevel
│   ├── ports/               # Repository, EmbeddingProvider, LegalDocumentParser, RepositoryScanner
│   ├── services/            # Deterministic citation verification & canonical reference normalization
│   └── exceptions.py        # Typed domain & security exceptions
├── application/             # Use cases & orchestration workflows (Ingestion, Pre-Filter, Audit)
└── infrastructure/          # Adapters (PostgreSQL/pgvector, Gemini embeddings, AST scanner, CLI)
```

Architectural decisions and trade-offs are recorded in [`docs/adr/0000-index.md`](docs/adr/0000-index.md).

---

## Tech Stack

- **Language & Tooling:** Python 3.12, `uv`, `ruff`, `mypy` (strict), `pytest`
- **Persistence & Vector Search:** PostgreSQL 16 + `pgvector` (768-dim embeddings + GIN FTS + RRF)
- **LLM & Embeddings:** Google Gemini SDK (`gemini-embedding-001` fixed at 768 dimensions)

---

## Quick Start

### Prerequisites
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Docker Desktop (for local PostgreSQL 16 + `pgvector`)

### Setup & Verification
```powershell
# 1. Start PostgreSQL + pgvector
docker compose up -d

# 2. Sync virtual environment and dependencies
uv sync

# 3. Configure local environment variables
Copy-Item .env.example .env

# 4. Run static analysis, domain purity check, and test suite
uv run ruff check .
uv run mypy src
uv run pytest -v
```

---

## Roadmap

- [x] **Sprint 1 — Domain & Bi-Temporal Persistence:** Pure domain entities, multi-tenant invariants, PostgreSQL/`pgvector` hybrid RRF search, and deterministic citation verifier.
- [ ] **Sprint 2 — Legal Ingestion & Deterministic Pre-Filter:** Structural parser for EU AI Act / GDPR / AEPD / internal policies, 768-dim embedding adapter, and AST + manifest repository scanner.
- [ ] **Sprint 3 — OWASP Guardrails & Multi-Agent Audit Graph:** Input/output prompt-injection sanitization (`untrusted_context`), LangGraph audit workflow, and CLI entrypoint.