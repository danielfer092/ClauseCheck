---
name: sdd-verify
description: Audit the completed implementation against spec.md, verify architectural purity, run all static/dynamic checks, and perform an adversarial review.
---
# Skill: SDD Verification & Adversarial Audit (`sdd-verify`)

## Trigger & Inputs
- Invoke when all tasks in `tasks.md` are marked `[x]` (`phase: verify`).
- Read ONLY:
  1. `specs/NNN-feature-name/spec.md`
  2. `specs/NNN-feature-name/tasks.md`
  3. Implementation and test files modified during the sprint.

## Hard Constraints
- **Receipt-Driven Verification:** Never report a pass without executing the actual CLI command and inspecting its exit code and output.
- **Domain Purity Check:** Programmatically verify zero forbidden imports (`fastapi`, `langchain`, `langgraph`, `sqlalchemy`, `asyncpg`, `pgvector`, `pydantic_settings`) exist anywhere under `src/domain/`.

## Verification Protocol
1. Run static analysis:
   - `uv run ruff check .`
   - `uv run mypy src`
2. Run full test suite:
   - `uv run pytest -v`
3. Run domain import isolation check:
   - `uv run python -c "import ast, pathlib; forbidden={'fastapi','langchain','langgraph','sqlalchemy','asyncpg','pgvector','pydantic_settings'}; bad=[f'{p}:{n}' for p in pathlib.Path('src/domain').rglob('*.py') for node in ast.walk(ast.parse(p.read_text())) if isinstance(node,(ast.Import,ast.ImportFrom)) for n in ([a.name.split('.')[0] for a in node.names] if isinstance(node,ast.Import) else ([node.module.split('.')[0]] if node.module else [])) if n in forbidden]; assert not bad, f'Forbidden domain imports: {bad}'; print('Domain purity: PASS')"`
4. **Requirement Traceability Audit:** Verify every `[REQ-XX]` in `spec.md` has both implementation code and at least one passing test.
5. **Adversarial Review:** Review the diff/code specifically trying to break multi-tenant isolation, bypass prompt sanitization, or inject ungrounded citations.

## Output Schema (Verification Report)
- **CLI Receipts:** Exact output summaries for `ruff`, `mypy`, `pytest`, and `Domain purity`.
- **Traceability Table:** `[REQ-XX]` -> `PASS` / `FAIL` with `file:line` references.
- **Adversarial Findings:** Any edge cases uncovered (must be resolved before marking `done`).

## Exit Gate
- If all checks pass, update `specs/NNN-feature-name/state.yaml` to `phase: "done"` and `gates.verify_passed: true`.