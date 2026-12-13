# Architectural Decision Records (ADRs)

This directory documents transversal architectural decisions for **ClauseCheck** using a lightweight MADR format. Feature-level designs live in `specs/NNN-feature-name/design.md`.

| ADR | Title | Status | Scope |
| :--- | :--- | :--- | :--- |
| [0001](0001-hexagonal-architecture-and-domain-purity.md) | Hexagonal Architecture and AST-Enforced Domain Purity | Accepted | All Sprints |
| [0002](0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md) | PostgreSQL + pgvector Hybrid RRF with CTE Tenant & Temporal Filtering | Accepted | Sprint 1+ |
| [0003](0003-fixed-768-embedding-dimensionality-and-canonical-refs.md) | Fixed 768-Dimensional Embeddings and Canonical Article References | Accepted | Sprint 1–2 |
| [0004](0004-zero-cost-ast-prefilter-before-llm-invocation.md) | Zero-Cost Deterministic AST Pre-Filter Before LLM Invocation | Accepted | Sprint 2–3 |