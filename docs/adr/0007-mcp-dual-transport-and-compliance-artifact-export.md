# ADR-0007: MCP Dual-Transport Trust Boundary and Deterministic Compliance Artifact Export

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** ClauseCheck Architecture & AppSec
- **Feature / Sprint:** `005-mcp-server-and-sarif` (Sprint 5 — transversal to Sprint 6 remote MCP deployment & auth hardening)
- **Related:**
  - [ADR-0001: Hexagonal Architecture and Domain Purity](./0001-hexagonal-architecture-and-domain-purity.md)
  - [ADR-0002: PostgreSQL pgvector Hybrid RRF and Tenant Isolation](./0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md)
  - [ADR-0004: Zero-Cost AST Pre-Filter Before LLM Invocation](./0004-zero-cost-ast-prefilter-before-llm-invocation.md)
  - [ADR-0005: Random-Nonce XML Guardrails and Fail-Closed Citation Grounding](./0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)
  - [ADR-0006: Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting](./0006-privacy-preserving-observability.md)
  - [ClauseCheck Security Threat Model](../security/threat-model.md)

---

## 1. Context and Problem Statement

In Sprint 5 (`005-mcp-server-and-sarif`), ClauseCheck expands from local CLI and FastAPI REST delivery into two new external integration surfaces that carry distinct security and reliability requirements across Sprints 5 and 6:

1. **IDE / Agentic Protocol Surface (Model Context Protocol):** ClauseCheck must expose its compliance engine to local IDE clients (Claude Code, OpenCode, Cursor, Antigravity) over `stdio` today while remaining architecturally ready for multi-tenant remote `streamable_http` deployment in Sprint 6. Moreover, `uv.lock` resolves `mcp==2.3.0`, where `mcp.server.fastmcp.FastMCP` was removed in favor of `mcp.server.mcpserver.MCPServer`.
2. **External Compliance Artifacts & CI/CD Gates:** ClauseCheck must export OASIS **SARIF v2.1.0** for GitHub Code Scanning, **Model Cards / System Cards**, **EU AI Act Article 50 Transparency Notices**, and **PR Compliance Summaries** both from MCP tools and from CI/CD pipelines.

These surfaces introduce four transversal architectural risks:
- **Transport Asymmetry & Arbitrary Filesystem Read:** Allowing `repository_path` is ergonomic in a local developer `stdio` session confined to a workspace root, but catastrophic if ever permitted on a remote HTTP server (arbitrary server disk read / symlink traversal).
- **`stdio` Protocol Corruption:** Any accidental log line, bare `print()`, or `SECURITY_AUDIT_STREAM=stdout` JSON record breaks MCP JSON-RPC framing on `stdout`.
- **Lost CI Visibility on Blocked Merges:** If a CLI compliance gate exits non-zero (`2`) before persisting SARIF and PR summary files, GitHub Code Scanning receives zero line annotations precisely when developers need them most.
- **Unverified or Injected Compliance Artifacts:** Allowing unverified LLM findings (`citation_verified=False`), unsafe file paths (`../`, `/etc/...`), raw HTML/Markdown breakouts, secrets, or GitHub Actions workflow commands (`::error::`) into SARIF or PR comments undermines compliance integrity and enables CI/PR injection.

---

## 2. Decision

ClauseCheck establishes a **dual-transport MCP trust boundary on `mcp==2.3.0` (`MCPServer`)** paired with a **pure-domain, stateless, fail-closed compliance artifact export pipeline**:

### 2.1 Native `mcp==2.3.0` `MCPServer` Adoption & Hexagonal Isolation
- Adopt `mcp.server.mcpserver.MCPServer` directly without downgrading to `mcp<2`, leveraging built-in `run_stdio_async()`, `streamable_http_app()`, `ResourceSecurity`, `TransportSecuritySettings`, and `TokenVerifier` / `AuthSettings`.
- Keep the entire `mcp` SDK confined strictly to `src/infrastructure/entrypoints/mcp/`, and add `"mcp"` to `FORBIDDEN_DOMAIN_IMPORTS` in `tests/unit/test_domain_purity.py` (`ADR-0001`).

### 2.2 Dual-Transport Trust Boundary (`stdio` vs. `streamable_http`)
- **Local `stdio` Transport (Primary in Sprint 5):**
  - **Absolute `stdout` Purity:** Startup forces all logging handlers and `SecurityAuditEmitter` (`ADR-0006`) strictly to `stderr` (or optional rotating files under `logs/`), overriding `SECURITY_AUDIT_STREAM=stdout`.
  - **Workspace Path Confinement:** `repository_path` (and optional opt-in artifact output paths) MUST resolve strictly inside `MCP_ALLOWED_ROOT` (`Path.resolve().is_relative_to(...)`), rejecting NUL/control characters, `..` traversal, and escaping symlinks fail-closed while emitting `security.mcp.path_denied` on `surface="mcp"`.
- **Remote `streamable_http` Transport (Prepared in Sprint 5, Deployed/Hardened in Sprint 6):**
  - **Zero Server Filesystem Access:** Any tool call passing `repository_path` or `output_dir` in `streamable_http` mode is unconditionally rejected fail-closed (`security.mcp.remote_path_forbidden`); remote clients MUST submit bounded `inline_payload` or `prefilter_assessment` payloads.
  - **Built-In Hardening & Auth Seam:** `create_streamable_http_app()` enforces `ResourceSecurity(reject_path_traversal=True, reject_absolute_paths=True, reject_null_bytes=True)`, `TransportSecuritySettings(enable_dns_rebinding_protection=True, ...)`, bounded `max_request_body_size`, and fails closed at startup in `ENVIRONMENT="production"` if no `TokenVerifier` is configured.

### 2.3 Stateless Artifact Generation Contract & Pure Domain Ownership
- All artifact serializers (`export_audit_report_to_sarif`, `generate_model_card_markdown`, `generate_art50_transparency_notice_markdown`, `generate_pr_summary_markdown`) live in `src/domain/services/` using pure stdlib + `pydantic` and accept an optional `TextScrubberPort` (`src/domain/ports/compliance_artifacts.py`) implemented by `infrastructure.observability.scrubber`.
- **Fail-Closed Grounding & Sanitization:** Every serializer rejects `citation_verified=False` (`UnverifiedCitationError`), preserves `needs_human_review=True`, normalizes SARIF `artifactLocation.uri` to safe relative POSIX paths (neutralizing traversal/absolute host paths), escapes HTML/Markdown breakouts and GitHub Actions workflow commands (`::error::`, etc.), and scrubs secrets.
- **Stateless MCP Response Contract:** `generate_compliance_artifacts` always returns rendered artifacts as structured fields (`sarif_report`, `model_card_markdown`, `transparency_notice_markdown`, `pr_summary_markdown`) inside its JSON-RPC response—compatible with both `stdio` and remote `streamable_http`. Any optional disk write is opt-in (`MCP_ALLOW_LOCAL_ARTIFACT_WRITES=true`) and restricted exclusively to local `stdio` under `MCP_ALLOWED_ROOT`.

### 2.4 CLI Artifact-First Persistence & CI Idempotency Contract
- **Persist Artifacts Before Exit Code `2`:** In `src/infrastructure/entrypoints/cli/audit.py`, when `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, or `--pr-comment-out` are supplied alongside `--fail-on-risk`, all requested artifact files MUST be written to disk and the `AuditReport` JSON emitted to `stdout` **before** evaluating the risk/grounding gate and returning exit code `2` (distinct from operational error `1`). This guarantees that `github/codeql-action/upload-sarif` (`if: always()`) and PR commenting always have valid artifacts when a merge is blocked.
- **Idempotent PR Comments:** `generate_pr_summary_markdown()` prefixes every summary with the deterministic HTML marker `<!-- clausecheck-compliance-summary -->`. The reusable GitHub workflow (`.github/workflows/compliance-gate.yml`) searches existing PR comments for that marker and updates the comment in place rather than posting duplicates on every push, executing strictly on `pull_request` events (never `pull_request_target`) with 40-char SHA-pinned actions, minimal `permissions`, and `env:`-bound inputs.

---

## 3. Considered Options & Discarded Alternatives

1. **Pinning `mcp<2` to keep legacy `mcp.server.fastmcp.FastMCP`:**
   - *Discarded:* Introduces technical debt and CVE exposure risk under `pip-audit --strict`, and forfeits `mcp` 2.x's native `ResourceSecurity`, `TransportSecuritySettings`, and `TokenVerifier` primitives.
2. **Allowing `generate_compliance_artifacts` to write arbitrary paths on disk by default:**
   - *Discarded:* Breaks stateless remote MCP compatibility and creates an arbitrary file-overwrite vector if an untrusted prompt manipulates an IDE agent's tool arguments.
3. **Exiting immediately with code `2` before writing SARIF / PR summary files in CLI:**
   - *Discarded:* Deprives GitHub Code Scanning and PR reviewers of inline compliance diagnostics on failed gates.
4. **Implementing SARIF / Model Card rendering inside `src/infrastructure/entrypoints/mcp/` or CLI scripts:**
   - *Discarded:* Duplicates logic between MCP and CLI surfaces and violates `ADR-0001` by coupling compliance reporting rules to transport adapters.

---

## 4. Consequences

### Positive
- Single pure-domain source of truth for SARIF v2.1.0, Model Cards, EU AI Act Art. 50 notices, and PR summaries shared identically across MCP tools and CI/CD CLI runs.
- Clean security separation between local developer `stdio` ergonomics and zero-disk-I/O remote `streamable_http` readiness for Sprint 6.
- Zero JSON-RPC framing corruption under `stdio` and zero duplicated PR comment noise in CI.
- Day-1 `ADR-0006` visibility (`surface="mcp"`) with bounded metric labels and unsampled `stderr` security audit events.

### Negative & Trade-offs
- Local IDE users wishing to scan paths outside the current directory must explicitly configure `MCP_ALLOWED_ROOT`.
- Neutralizing invalid `source_file` paths in SARIF (rather than crashing the whole export) means malformed path strings surface as `_redacted_unsafe_path_` with `path_neutralized: true` metadata, requiring human inspection when triggered.
- Remote `streamable_http` authentication (`TokenVerifier` backed by OAuth2/OIDC) remains a fail-closed seam in Sprint 5 until cloud identity infrastructure lands in Sprint 6.

---

## 5. Verification Gates

Before accepting this ADR as `Accepted` upon Sprint 5 completion:
1. `tests/unit/test_domain_purity.py` enforces `"mcp"` in `FORBIDDEN_DOMAIN_IMPORTS`.
2. Unit tests verify local workspace confinement, symlink escape rejection, remote `repository_path` prohibition, `stdio` `stdout` purity with `SECURITY_AUDIT_STREAM=stdout`, SARIF v2.1.0 schema & path neutralization, `UnverifiedCitationError` fail-closed guard, HTML/Markdown/workflow-command escaping, and CLI artifact persistence prior to exit code `2`.
3. Static CI security tests verify SHA-40 action pinning, least-privilege `permissions`, `env:`-only input binding, `persist-credentials: false`, `if: always()` SARIF upload, and `<!-- clausecheck-compliance-summary -->` idempotency.
4. E2E suites (`tests/e2e/test_mcp_server_e2e.py` and `tests/e2e/test_sarif_and_artifacts_e2e.py`) pass under `uv run pytest tests/e2e -m e2e -v`.
