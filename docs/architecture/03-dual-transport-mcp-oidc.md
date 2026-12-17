# Dual-Transport MCP Trust Boundary & OAuth2/OIDC Flow (`ADR-0007`, `ADR-0008`)

Local IDE sessions run over `stdio` with workspace confinement and `stderr`-only logs, while remote `streamable_http` enforces OAuth2/OIDC JWT/JWKS authentication, per-tenant `429` rate limiting, strict claim-to-tenant binding, and zero server filesystem access.

```mermaid
sequenceDiagram
    participant Client as "Remote MCP Client"
    participant Headers as "SecurityHeadersMiddleware"
    participant AuthN as "BearerAuthBackend + OidcJwtVerifier"
    participant RL as "RemoteMCPRateLimitMiddleware"
    participant Gate as "RequireAuthMiddleware"
    participant Tool as "MCPServer Tool Handler"

    Client->>Headers: "POST /mcp (Authorization: Bearer JWT)"
    Headers->>AuthN: "Forward request"
    AuthN->>AuthN: "Verify RS256/ES256/EdDSA via JWKS + iss/aud/exp/nbf + tenant_id"
    AuthN->>RL: "Populate get_access_token()"
    alt "Authenticated tenant exceeds quota"
        RL-->>Client: "429 Too Many Requests (Retry-After, JSON-RPC -32029, P2 Audit)"
    else "Unauthenticated/invalid exceeds IP quota"
        RL-->>Client: "429 Too Many Requests (P2 Audit via trusted-proxy IP)"
    else "Within quota"
        RL->>Gate: "Forward to RequireAuthMiddleware"
        Gate->>Tool: "Invoke tool (401 if unauthenticated)"
        alt "repository_path supplied remotely"
            Tool-->>Client: "Fail-closed P1 security.mcp.remote_path_forbidden"
        else "tenant_id != JWT tenant_id"
            Tool-->>Client: "Fail-closed P1 security.auth.tenant_mismatch"
        else "Valid inline_payload / query"
            Tool-->>Client: "200 Grounded AuditReport / SARIF / Art. 50"
        end
    end
```
