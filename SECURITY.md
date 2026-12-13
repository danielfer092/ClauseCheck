# Security Policy

## Supported Versions

Security updates and vulnerability patches are applied to the active development branch (`main`) and current ClauseCheck MVP milestones.

| Version / Branch | Supported |
| :--- | :--- |
| `main` | Yes |
| Feature branches (`feat/*`, `chore/*`) | Best effort during active PR lifecycle |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for exploitable vulnerabilities, credential exposure, or bypasses of compliance/security guardrails.

To report a security issue privately:
1. Open a private **GitHub Security Advisory** via the repository's **Security** tab (`Security` -> `Advisories` -> `Report a vulnerability`).
2. Include reproduction steps, affected files or components, potential impact (e.g., tenant isolation, prompt injection, secret leakage, static scanner bypass), and any suggested remediation.

### Response Targets
- **Acknowledgement:** Within 48 hours of report submission.
- **Triage & Remediation Plan:** Within 7 days for confirmed vulnerabilities, prioritized by severity (`CRITICAL` / `HIGH` fixed before any release or milestone merge).

## Security Controls Enforced in ClauseCheck

ClauseCheck enforces defense-in-depth across architecture and CI/CD:
- **Hexagonal Domain Purity (`ADR-0001`):** `src/domain/` is AST-verified to prohibit I/O, OS, network, ORM, and LLM SDK imports.
- **Multi-Tenant Isolation (`ADR-0002`):** PostgreSQL + `pgvector` queries enforce `(tenant_id = :tenant_id OR source_type = 'public_law')` inside the initial CTE prior to ranking.
- **Zero-Execution Static Scanning (`ADR-0004`):** Target repositories are inspected via `ast.parse`, `tomllib`, and `yaml.safe_load` only; real `.env` files (and symlinks resolving to `.env*`) are excluded unread, and escaping symlinks are rejected.
- **Automated CI Gates:** Every PR to `main` runs `bandit` SAST, `pip-audit` against locked dependencies, `gitleaks` secret scanning, strict `mypy`, `ruff`, and automated test coverage enforcement.
