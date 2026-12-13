---
name: sdd-apply
description: Execute approved TDD tasks from tasks.md one by one following strict RED -> GREEN -> REFACTOR discipline.
---
# Skill: SDD TDD Implementation (`sdd-apply`)

## Trigger & Inputs
- Invoke ONLY when `state.yaml` has `gates.tasks_approved: true` (`phase: apply`).
- Read ONLY:
  1. `specs/NNN-feature-name/design.md`
  2. `specs/NNN-feature-name/tasks.md`
  3. `.agent/rules/00-sdd-orchestrator.md`

## Hard Constraints
- Execute tasks **sequentially** (`TASK-01`, `TASK-02`, ...). Do not skip ahead.
- Follow strict TDD for every task:
  1. **RED:** Write the unit/integration test first and run `uv run pytest <test_file>` to confirm it fails for the expected reason.
  2. **GREEN:** Write the minimal, clean production code in `src/` to make the test pass.
  3. **REFACTOR:** Ensure type annotations (`mypy --strict` compatible), docstrings, and `ruff` compliance without breaking tests.
- Never mark `- [x]` in `tasks.md` without executing the task's `Verification` command.

## Exit Gate
- Once all tasks in `tasks.md` are checked `[x]`, update `state.yaml` to `phase: "verify"` and automatically transition to `sdd-verify`.