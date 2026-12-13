# ADR-0001: Hexagonal Architecture and AST-Enforced Domain Purity

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
ClauseCheck audits software repositories against binding regulations (EU AI Act, GDPR). Regulatory rules, citation verification, and multi-tenant invariants must remain deterministic, auditable, and testable without live databases, file systems, or LLM APIs.

## Decision
Structure the codebase into three strict concentric layers (`src/domain/`, `src/application/`, `src/infrastructure/`):
1. `src/domain/` contains only pure Python entities, value objects, domain services, typed exceptions, and abstract ports (`Protocol`/`ABC`).
2. `src/domain/` is strictly forbidden from importing `os`, `sys`, `pathlib` I/O operations, `subprocess`, network clients, ORMs, or LLM SDKs.
3. Enforce this boundary automatically via an AST inspection test (`tests/unit/test_domain_purity.py`) executed on every verification gate.

## Alternatives Discarded
- **Traditional layered architecture (ORM models as domain entities):** Rejected because SQLAlchemy/pgvector coupling leaks persistence concerns into compliance rules and slows unit testing.
- **Convention-only boundaries without AST enforcement:** Rejected because AI coding agents frequently introduce convenience imports (`os.getenv`, `logging`, SDK types) into domain modules unless blocked deterministically.

## Consequences
- **Positive:** Domain unit tests execute in milliseconds with zero mocks; swapping LLM providers or storage backends requires zero domain changes.
- **Negative:** Requires explicit mapping between domain entities and infrastructure DTOs/ORM models.