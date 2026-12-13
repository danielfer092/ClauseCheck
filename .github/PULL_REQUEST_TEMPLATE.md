## Summary
- Concise summary of changes across hexagonal layers (`domain`, `application`, `infrastructure`) or tooling/CI.

## SDD & ADR Traceability
- **Feature Spec / ADR:** `specs/NNN-feature-name/spec.md` (or `N/A` for maintenance/chore PRs)
- **Verification (`sdd-verify`):** `PASS` / `N/A`
- **Adversarial Review (`judgment-day`):** `APPROVED` / `N/A`

## Verification Checklist
- [ ] **Hexagonal Domain Purity (`ADR-0001`):** `uv run pytest tests/unit/test_domain_purity.py -v` passes with zero forbidden imports under `src/domain/`.
- [ ] **Lint & Formatting:** `uv run ruff check .` and `uv run ruff format --check .` pass.
- [ ] **Strict Typing:** `uv run mypy src` passes with zero errors.
- [ ] **Automated Tests:** `uv run pytest tests/unit -v` and `uv run pytest tests/integration -v` pass (with `@pytest.mark.e2e` excluded by default).
- [ ] **Security & Secrets:** `uvx bandit -c pyproject.toml -r src -ll` and `pip-audit` pass, and no `.env` files, API keys, or secrets are staged.
