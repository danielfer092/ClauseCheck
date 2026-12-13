---
name: sdd-explore
description: Explore the current codebase, existing domain entities, ports, and Master Spec constraints before drafting a feature specification.
---
# Skill: SDD Codebase & Constraint Explorer (`sdd-explore`)

## Trigger & Inputs
- Invoke at the start of a new feature/sprint (`phase: explore`) or when evaluating architectural impact.
- Read ONLY:
  1. `specs/000-master-spec.md`
  2. `.agent/rules/00-sdd-orchestrator.md`
  3. Existing directory tree and relevant files under `src/` and `tests/`.

## Hard Constraints
- **READ-ONLY PHASE:** Do NOT create or modify any files in `src/`, `tests/`, or `specs/` except initializing `specs/NNN-feature-name/state.yaml` if requested.
- Focus on discovering existing abstractions, potential naming collisions, missing ports, and security/compliance risks.

## Output Format (Concise Exploration Brief)
1. **Master Spec Alignment:** Which milestone/sprint items are targeted.
2. **Current Codebase Inventory:** Existing entities, ports, or adapters relevant to this feature (or confirmation of greenfield state).
3. **Architectural & Security Risks:** Specific edge cases (e.g., tenant leakage, unverified citations, temporal law versioning, cyclic imports).
4. **Recommended Feature Slug & Next Step:** Propose `specs/NNN-feature-name/` and ask permission to run `sdd-spec`.