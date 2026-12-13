---
name: sdd-design
description: Translate an approved spec.md into a Clean Architecture technical design (specs/NNN-feature-name/design.md) defining domain entities, ports, schemas, and module boundaries.
---
# Skill: SDD Technical Design (`sdd-design`)

## Trigger & Inputs
- Invoke ONLY when `state.yaml` has `gates.spec_approved: true` (`phase: design`).
- Read ONLY:
  1. `specs/NNN-feature-name/spec.md`
  2. `.agent/rules/00-sdd-orchestrator.md`
  3. Existing interfaces in `src/domain/` (if any).

## Hard Constraints
- **DO NOT** write production code in `src/` or tests in `tests/`.
- Strictly enforce Hexagonal Architecture dependency rules:
  - `src/domain/` imports ONLY Python stdlib and pure `pydantic`.
  - `src/application/` imports ONLY from `src/domain/`.
  - `src/infrastructure/` implements `src/domain/ports/`.

## Output Schema (`specs/NNN-feature-name/design.md`)
1. **Architecture Layer Mapping:** Exact file paths to create/modify across `domain/`, `application/`, and `infrastructure/`.
2. **Domain Models & Value Objects:** Exact Pydantic v2 schemas, field types, validators, and custom domain exceptions.
3. **Ports (Interfaces):** Exact `typing.Protocol` or `ABC` method signatures with type annotations.
4. **Persistence / External Contracts:** SQL DDL, indexes (`pgvector` HNSW, `tsvector` GIN), or API/MCP schemas if within scope.
5. **Traceability Matrix:** Markdown table mapping every `[REQ-XX]` from `spec.md` to exact classes/methods in `design.md`.

## Exit Gate
- Update `state.yaml` to `phase: "design"` and `design_approved: false`.
- Present `design.md` to the user and **STOP** until explicit approval is granted.