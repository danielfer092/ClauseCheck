# ADR-0008: Cloud OAuth2/OIDC Identity Binding, Off-Host SIEM/WORM Shipping, and LLMOps Evaluation Isolation

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** ClauseCheck Architecture & AppSec
- **Feature / Sprint:** `006-cloud-auth-and-rag-eval` (Sprint 6)
- **Related:**
  - [ADR-0001: Hexagonal Architecture and Domain Purity](./0001-hexagonal-architecture-and-domain-purity.md)
  - [ADR-0002: PostgreSQL pgvector Hybrid RRF and Tenant Isolation](./0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md)
  - [ADR-0005: Random-Nonce XML Guardrails and Fail-Closed Citation Grounding](./0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)
  - [ADR-0006: Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting](./0006-privacy-preserving-observability.md)
  - [ADR-0007: MCP Dual-Transport Trust Boundary and Deterministic Compliance Artifact Export](./0007-mcp-dual-transport-and-compliance-artifact-export.md)
  - [ClauseCheck Security Threat Model](../security/threat-model.md)

---

## 1. Context and Problem Statement

Sprint 5 (`ADR-0007`) delivered local `stdio` MCP execution and prepared a fail-closed `TokenVerifier` seam for remote `streamable_http` deployment, while Sprint 4 (`ADR-0006`) established local `stderr`/`stdout` JSON security audit logging (`SecurityAuditEmitter`). Moving ClauseCheck to cloud production and thesis-level LLMOps evaluation exposes four transversal architectural boundaries:

1. **Multi-Tenant OAuth2/OIDC & Remote MCP Rate Limiting:** Remote `streamable_http` and cloud FastAPI deployments must verify external IdP JWTs via JWKS, bind every operation to a validated `tenant_id` claim, and throttle per-tenant / pre-auth IP floods without double-verifying tokens or breaking local `stdio` IDE ergonomics.
2. **Tamper-Resistant Off-Host Security Auditing & Database Audit Trail:** Local container logs can be lost or tampered with on host compromise, and security events lack deterministic `P1`/`P2` operational alert priorities and PostgreSQL DDL/privilege audit coverage (`pgaudit`).
3. **LLM / Embedding Free-Tier Quota Exhaustion:** Batch evaluation runs (20-case Ragas suite) and multi-query audits risk hitting upstream RPM quotas (e.g., Gemini Free Tier 100 embed RPM) unless proactive outbound pacing and jittered backoff are enforced across adapters without polluting `src/domain/` or `src/application/`.
4. **LLMOps Evaluation Dependency & Purity Risk:** Adding `ragas` and JWT/OIDC libraries directly to core runtime or domain layers would violate `ADR-0001` and expand container attack surface under `pip-audit --strict`.

---

## 2. Decision

1. **Resource-Server OAuth2/OIDC Identity Binding & Middleware-Scoped Remote MCP Rate Limiting:**
   - Adopt `pyjwt` + `cryptography` (already resolved in `uv.lock` via `mcp==2.3.0`) inside `src/infrastructure/auth/oidc.py` to implement `mcp.server.auth.provider.TokenVerifier` (`OidcJwtVerifier`) and reusable FastAPI Bearer verification, strictly restricted to asymmetric signatures (`RS256`, `ES256`, `EdDSA`), validating `iss`/`aud`/`exp`/`nbf`/scopes, and extracting a `validate_tenant_id`-compliant tenant claim.
   - Insert `RemoteMCPRateLimitMiddleware` inside `mcp`'s `AuthenticationMiddleware` + `AuthContextMiddleware` and ahead of `RequireAuthMiddleware` in `create_streamable_http_app()` so authenticated calls read `get_access_token()` without re-parsing JWTs (keyed by verified `tenant_id`), unauthenticated/rejected floods fall back to trusted-proxy-resolved IP, and local `stdio` stays unthrottled.

2. **Fail-Closed Scrubbing, Fail-Open Off-Host SIEM/WORM, `P1`/`P2` Priority & PostgreSQL `pgaudit`:**
   - Extend `SecurityAuditEvent` (`src/domain/ports/telemetry.py`) with pure `AlertPriority` (`P1`/`P2`/`P3`/`NONE`) classification (`classify_alert_priority`) and attach an optional `.env`-configured `SiemHttpShipper` (`src/infrastructure/observability/siem.py`) executed strictly **after** `safe_scrub(..., channel="siem")`. Mode 0 emits zero outbound SIEM traffic; production rejects non-loopback `http://` SIEM URLs; external sink outages degrade fail-open via bounded queueing and exponential backoff.
   - Configure PostgreSQL `pgaudit` (`pgaudit.log = 'ddl,role,write'`, `pgaudit.log_parameter = off`) alongside `log_statement = 'ddl'` and graceful `CREATE EXTENSION IF NOT EXISTS pgaudit` fallback in `scripts/init-db.sql`, preventing `internal_policy` parameter leakage into DB logs while preserving least-privilege `clausecheck_audit_ro` isolation.

3. **Infrastructure-Only Proactive Outbound RPM Limiter & Jittered Backoff:**
   - Implement `AsyncOutboundRateLimiter` in `src/infrastructure/llm/rate_limiter.py` combining token-bucket RPM pacing with exponential backoff + bounded jitter on `429`/`ResourceExhausted`, using injectable monotonic clock/sleeper/RNG hooks so unit tests run deterministically with zero wall-clock sleep. Share it across LLM/Embeddings adapters and the live evaluation runner while keeping `src/domain/` and `src/application/` completely unaware of rate-limiting mechanics.

4. **Optional `[eval]` Dependency Isolation & Dual-Mode 20-Case Evaluation:**
   - Isolate `ragas` under `[project.optional-dependencies] eval` in `pyproject.toml` (excluded from production `Dockerfile` `--no-dev`) and add `"ragas"`, `"jwt"`, `"pyjwt"`, `"joserfc"`, `"authlib"`, and `"cryptography"` to `FORBIDDEN_DOMAIN_IMPORTS` in `tests/unit/test_domain_purity.py`.
   - Maintain a single 20-case YAML dataset (`data/eval/clausecheck_eval_20.yaml`: 5 baseline, 5 temporal, 5 hierarchy/tenant, 5 prompt-injection traps) executed both in zero-network CI offline mode and live `@pytest.mark.e2e` Ragas mode.

---

## 3. Considered Options & Discarded Alternatives

1. **Running `ragas` inside core `[project.dependencies]` and production Docker image:**
   - *Discarded:* Bloats production runtime container, increases supply-chain CVE exposure under `pip-audit --strict` / Trivy, and is unnecessary for runtime audit serving.
2. **Enforcing remote MCP rate limiting via an external duplicate JWT decode inside middleware:**
   - *Discarded:* Wastes cryptographic verification work and risks subtle claim-validation drift versus `mcp`'s `BearerAuthBackend`. Ordering inside `AuthContextMiddleware` reuses `get_access_token()` cleanly.
3. **Enabling `pgaudit.log_parameter = on` in PostgreSQL:**
   - *Discarded:* Risk of writing confidential `internal_policy` text or embeddings into PostgreSQL log files (`ADR-0006` confidentiality conflict).

---

## 4. Consequences

### Positive
- Zero new unverified cryptography libraries in `uv.lock` (`pyjwt` + `cryptography` already vetted via `mcp==2.3.0`).
- Unified tenant isolation and quota governance across FastAPI, remote MCP, outbound LLM/Embeddings calls, and Ragas evaluations.
- Full `ADR-0001` domain/application purity preserved with deterministic, zero-sleep unit tests.

### Negative & Trade-offs
- `InMemoryRateLimiter` remains process-local; multi-replica horizontal scaling in future phases would swap the rate-limiter backend for a shared store (e.g., Redis) behind the same middleware boundary.
- Live `ragas` E2E execution requires installing the optional `eval` extra (`uv sync --extra eval`) plus live DB/LLM credentials, while offline deterministic evaluation always runs in CI.
