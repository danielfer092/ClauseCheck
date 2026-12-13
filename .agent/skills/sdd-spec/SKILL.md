---
name: sdd-spec
description: Create or update a formal feature specification (specs/NNN-feature-name/spec.md) with verifiable requirements and acceptance criteria before any design or code is written.
---
# Skill: SDD Specification (`sdd-spec`)

## Trigger & Inputs
- Invoke after `sdd-explore` (`phase: spec`).
- Read ONLY:
  1. `specs/000-master-spec.md`
  2. `.agent/rules/00-sdd-orchestrator.md`
  3. Exploration findings for the target feature.

## Hard Constraints
- **DO NOT** write or modify application source code (`src/`) or tests (`tests/`).
- **DO NOT** prescribe low-level implementation details (SQL syntax, specific libraries) unless they are strict architectural invariants.
- Every requirement MUST have a unique ID (`[REQ-01]`, `[REQ-02]`, ...) and be objectively testable.

## Output Schema (`specs/NNN-feature-name/spec.md`)
1. **Context & Goal:** Problem statement and Master Spec traceability.
2. **Scope & Non-Goals:** Explicit inclusions and exclusions.
3. **Functional Requirements (`[REQ-XX]`):** Inputs, outputs, domain rules, edge cases, and explicit error conditions.
4. **Security & Compliance Invariants:** Multi-tenant isolation (`tenant_id = :tenant_id OR source_type = 'public_law'`), OWASP LLM guardrails, temporal norm validity, and domain purity.
5. **Acceptance Criteria (Given / When / Then):** Concrete scenarios mapping 1-to-1 to future automated tests.

## Exit Gate
- Create/update `specs/NNN-feature-name/state.yaml` with `phase: "spec"` and `spec_approved: false`.
- Present `spec.md` to the user and **STOP** until explicit approval is granted.