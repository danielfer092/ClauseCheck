# ClauseCheck Zero-Friction IDE & Agentic MCP Setup

ClauseCheck exposes its compliance engine over the **Model Context Protocol (`MCPServer`, `mcp>=2.0`)** using `stdio` as the primary local transport (`stdout` strictly reserved for JSON-RPC frames; all logs and unsampled security audits routed to `stderr`).

## Available MCP Tools

1. `audit_repository_snapshot`: Runs a grounded compliance audit (`surface="mcp"`, preserving `€0` short-circuiting) and optionally returns SARIF v2.1.0, Model Card, and EU AI Act Art. 50 Transparency Notice in one call.
2. `prefilter_repository_snapshot`: Executes zero-cost (`€0`) AST/manifest/Shadow-AI triage with zero database or LLM calls.
3. `query_regulations`: Read-only bi-temporal hybrid search over active EU AI Act, GDPR, AEPD, and tenant-scoped internal policy clauses.
4. `generate_compliance_artifacts`: Statelessly renders OASIS SARIF v2.1.0, Model Card, Art. 50 Transparency Notice, and PR Summary Markdown from a verified `AuditReport`.

## Client Configuration Templates

- **Claude Code:** Copy [`claude-code.mcp.json`](./claude-code.mcp.json) to `.mcp.json` at your repository root, or register via CLI:
  ```bash
  claude mcp add clausecheck \
    -e PYTHONPATH=src \
    -e MCP_TRANSPORT=stdio \
    -e MCP_ALLOWED_ROOT=. \
    -e SECURITY_AUDIT_STREAM=stderr \
    -- uv run --directory . python -m infrastructure.entrypoints.mcp.server
  ```
- **OpenCode:** Merge [`opencode.json`](./opencode.json) into your project's `opencode.json`.
- **Cursor / Antigravity:** Merge [`cursor-antigravity.mcp.json`](./cursor-antigravity.mcp.json) into `.cursor/mcp.json` or Antigravity's `mcp_config.json`, replacing `<PATH_TO_CLAUSECHECK_REPO>` and `<PATH_TO_AUTHORIZED_WORKSPACE>`.

## Security Notes (`ADR-0007`)

- Never hardcode secrets (`GOOGLE_API_KEY`, `DATABASE_URL`, `OBSERVABILITY_HMAC_KEY`) inside committed MCP JSON files; load them from `.env` or environment placeholders.
- Keep `MCP_ALLOWED_ROOT` scoped strictly to the workspace you intend to audit (`MCP_ALLOW_LOCAL_ARTIFACT_WRITES=false` by default).
