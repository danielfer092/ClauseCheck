---
name: sdd-tasks
description: Break down an approved design.md into atomic, sequential TDD tasks (specs/NNN-feature-name/tasks.md) ordered from domain inward to infrastructure.
---
# Skill: SDD Task Breakdown (`sdd-tasks`)

## Trigger & Inputs
- Invoke ONLY when `state.yaml` has `gates.design_approved: true` (`phase: tasks`).
- Read ONLY:
  1. `specs/NNN-feature-name/spec.md`
  2. `specs/NNN-feature-name/design.md`

## Hard Constraints
- Order tasks strictly from inner layers to outer layers:
  1. Domain models, exceptions & pure domain services (`src/domain/`)
  2. Domain ports (`src/domain/ports/`)
  3. Application use cases (`src/application/`)
  4. Infrastructure adapters & entrypoints (`src/infrastructure/`)
- Every implementation task MUST pair a test task (`tests/unit/` or `tests/integration/`) enforcing TDD (`RED -> GREEN -> REFACTOR`).
- Tasks must be atomic (completable and verifiable in a single focused cycle).

## Output Schema (`specs/NNN-feature-name/tasks.md`)
Markdown checklist where every item follows this exact template:
- `- [ ] **TASK-XX:** <Action-oriented Title>`
  - **Files:** Exact paths in `src/` and `tests/`.
  - **Covers:** `[REQ-XX]`
  - **TDD Steps:** Test cases to write first (RED), minimal implementation (GREEN), and cleanup (REFACTOR).
  - **Verification:** Exact command (`uv run pytest ...`, `uv run mypy src`, `uv run ruff check .`).

## Exit Gate
- Update `state.yaml` to `phase: "tasks"` and `tasks_approved: false`.
- Present `tasks.md` to the user and **STOP** until explicit approval is granted.