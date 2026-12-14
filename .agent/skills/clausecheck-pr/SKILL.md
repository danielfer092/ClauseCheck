---
name: clausecheck-pr
description: >
  Git branch hygiene, Conventional Commits, and Pull Request creation workflow for ClauseCheck.
  Trigger: When starting a new SDD sprint branch or creating/updating a Pull Request after sdd-verify and judgment-day pass.
license: MIT
metadata:
  author: danielfer092
  version: "1.0"
---

# ClauseCheck Branch & Pull Request Workflow

## When to Use
- **Sprint Start:** Creating a clean feature branch from an up-to-date `main` before running `sdd-apply`.
- **Sprint Delivery:** Preparing commits and opening a Pull Request into `main` after `sdd-verify` (`verify_passed: true`) and `judgment-day` (`APPROVED`) succeed.

## Non-Negotiable Guardrails
1. **Explicit Human Confirmation:** NEVER execute `git commit`, `git push`, or `gh pr create` without presenting the exact commit message, target branch, and PR body to the user and receiving explicit approval first.
2. **Never Force-Push `main`:** Force-pushing to `main` (`git push --force`) is strictly forbidden.
3. **Clean Commit Attribution:** Do NOT include `Co-Authored-By:` or AI attribution trailers in commit messages or PR descriptions.
4. **No Unverified Code:** Never open a PR if `specs/NNN-feature-name/state.yaml` does not have `gates.verify_passed: true`.
5. **`README.md` Up to Date:** Never open a PR until `README.md` reflects the sprint's deliverables, real usage/verification commands, security/architecture baseline updates, and current Roadmap checklist.

## Phase 1: Starting a Sprint Branch
1. Verify working tree is clean (`git status --short`).
2. Sync `main`: `git checkout main && git pull origin main`.
3. Create and checkout branch using kebab-case:
   - Feature sprint: `feat/NNN-feature-slug` (e.g., `feat/002-ingestion-and-guardrails`)
   - Bugfix: `fix/short-description`
   - Tooling/chore: `chore/short-description`

## Phase 2: Pre-PR Quality & Security Gate
Before staging or opening a PR, run and capture exit-0 receipts for all four checks:
```powershell
uv run ruff check .
uv run mypy src
uv run pytest tests/unit/test_domain_purity.py -v
uv run pytest -v
```
Verify `git diff --cached` / `git status` contains zero secrets (`.env`), caches, or unintended files, and confirm `README.md` reflects the completed sprint deliverables, commands, and roadmap status.

## Phase 3: Commit & PR Formatting
- **Commit Format (Conventional Commits in English):**
  `<type>(<scope>): <imperative summary>`
  Example: `feat(sprint-2): implement document ingestion pipeline and prompt injection guardrails`
- **PR Body Template:**
  ```markdown
  ## Summary
  - Concise summary of the sprint deliverables across hexagonal layers (`domain`, `application`, `infrastructure`).

  ## SDD & Adversarial Verification Receipts
  - **Spec:** `specs/NNN-feature-name/spec.md`
  - **Verification (`sdd-verify`):** `PASS` (`ruff`, `mypy`, AST domain purity, unit + integration tests)
  - **Adversarial Review (`judgment-day`):** `APPROVED`

  ## Requirement Traceability
  | Req ID | Layer / Module | Verification Test | Status |
  | :--- | :--- | :--- | :--- |
  | [REQ-01] | ... | ... | PASS |

  ## Test Plan
  - [x] `uv run ruff check .`
  - [x] `uv run mypy src`
  - [x] `uv run pytest -v`
  ```
- **Execution:** If GitHub CLI (`gh`) is authenticated for `danielfer092`, create the PR via `gh pr create --base main --head <branch> --title "<title>" --body "<body>"`; otherwise push the branch (`git push -u origin <branch>`) and output the ready-to-paste PR title and body.