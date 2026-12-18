# Feature Specification: Cloud Demo Hardening & Zero-Trust Web Playground (`008-cloud-demo-and-playground`)

## 1. Context & Goal

ClauseCheck must be deployable as a live, interactive demo for TFM (Master's Thesis) evaluation on free-tier cloud infrastructure (Neon PostgreSQL + `pgvector`, Render Docker Web Service, and a static GitHub Pages client) without weakening any security invariant established in `specs/000-master-spec.md`, `docs/security/threat-model.md`, and `ADR-0001` through `ADR-0009`.

**Master Spec Traceability:**
- **Section 2 & 5 (`PostgreSQL 16 + pgvector`, Free-Tier Cloud Deployment, Shift-Left API):** Enables managed-PostgreSQL TLS connectivity and non-superuser schema bootstrap, PaaS container port binding, and a browser-based audit client backed by the real `POST /api/v1/audit` pipeline (`€0` short-circuiting, hybrid RRF legal retrieval, random-nonce XML guardrails, and fail-closed citation grounding).

**Core Objective:**
Expose a zero-friction public Playground UI paired with the hardened production REST API while preserving `ENVIRONMENT="production"` authentication, strict origin allowlisting, TLS verification, secret redaction, and `src/domain/` / `src/application/` purity.

---

## 2. Scope & Non-Goals

### In Scope
1. **Strict Allowlisted CORS Policy (`CORS_ALLOWED_ORIGINS`):** Environment-configured HTTP origin allowlist in `SecuritySettings` and FastAPI middleware mounting only when explicitly configured.
2. **Managed PostgreSQL TLS Compatibility:** `asyncpg`-compatible handling of libpq TLS/channel-binding query parameters (`sslmode`, `channel_binding`) with fail-closed non-loopback TLS enforcement in `ENVIRONMENT="production"`.
3. **Managed PostgreSQL Schema Bootstrap Resilience:** Graceful handling of `insufficient_privilege` on role creation/grants in `scripts/init-db.sql` while keeping least-privilege roles on self-hosted PostgreSQL.
4. **Cloud PaaS Hardened Container (`Dockerfile`):** Support dynamic runtime `PORT` binding (default `8000`) for both `uvicorn` and `HEALTHCHECK` while retaining multi-stage build and non-root execution (`UID 10001`).
5. **Zero-Trust Static Web Playground (`playground/`):** Self-contained static client (`index.html`, `styles.css`, `app.js`) deployable to GitHub Pages with strict CSP, DOM-injection-safe rendering, volatile API key handling, curated presets, and full verdict visualization.
6. **Automated Unit & E2E Security Tests:** Regression tests covering CORS allowlist/blocking, TLS translation/rejection, `playground/` static AppSec assertions, and live `@pytest.mark.e2e` FastAPI verification.

### Explicit Non-Goals
- No weakening of `ENVIRONMENT="production"` authentication (`X-API-Key` or OAuth2/OIDC JWT/JWKS remains mandatory on `POST /api/v1/audit`; `ALLOW_DEV_UNAUTHENTICATED` stays `false` in production).
- No wildcard CORS (`*`), `Access-Control-Allow-Credentials: true`, cookies, or browser session tokens.
- No downgrade of remote `MCPServer` (`streamable_http`) OAuth2/OIDC requirements (`ADR-0008`).
- No third-party frontend frameworks, external CDNs, analytics/trackers, or `unsafe-inline` scripts in `playground/`.
- No server-side local filesystem scanning over HTTP (`InlineRepositoryPayload` / `PrefilterAssessment` remain the only HTTP audit inputs).
- No modifications to `src/domain/` or `src/application/` dependencies (`ADR-0001`).

---

## 3. Functional Requirements

### `[REQ-01]` Strict Allowlisted CORS (`CORS_ALLOWED_ORIGINS`)
- Add `cors_allowed_origins: list[str]` (mapped from `CORS_ALLOWED_ORIGINS`, defaulting to `[]`) to `SecuritySettings`.
- When `cors_allowed_origins` is empty (`[]`), FastAPI MUST NOT register `CORSMiddleware` (preserving zero cross-origin browser access by default).
- Each configured entry MUST be canonicalized and strictly validated as a pure origin (`scheme://host[:port]`):
  - Reject wildcard (`*`) anywhere in an origin entry.
  - Reject entries containing URL paths (other than empty/`/`), query strings, fragments, or embedded userinfo (`user:pass@`).
  - Reject non-HTTP(S) schemes.
  - In `ENVIRONMENT="production"`, reject plain `http://` origins whose host is not loopback (`localhost`, `127.0.0.1`, `[::1]`).
- When non-empty, FastAPI MUST mount `CORSMiddleware` with:
  - `allow_origins` = exact validated origins
  - `allow_methods` = `["GET", "POST", "OPTIONS"]`
  - `allow_headers` = `["Content-Type", "X-API-Key", "Authorization"]`
  - `allow_credentials=False`
- `SecurityHeadersMiddleware` MUST continue attaching defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security` in production when `enable_hsts=True`) on all responses, including CORS error/preflight responses.

### `[REQ-02]` Managed PostgreSQL TLS Compatibility (`asyncpg`)
- `DatabaseManager` MUST normalize managed PostgreSQL URIs containing libpq query parameters (`sslmode`, `channel_binding`) before passing them to `create_async_engine(..., driver="asyncpg")` so Neon/managed Postgres connection strings succeed without `TypeError: connect() got an unexpected keyword argument`.
- Behavior per `sslmode`:
  - `require`: enable verified TLS via `ssl.create_default_context()` passed cleanly in `connect_args["ssl"]` (never disabling certificate verification by default).
  - `verify-ca` / `verify-full`: enable verified TLS via `ssl.create_default_context()`.
  - `disable` / `prefer` / `allow`: in `ENVIRONMENT="production"` for non-loopback PostgreSQL hosts, fail closed with `PersistenceConfigError` / `AuditEngineError` when plaintext or unverified downgrade (`sslmode=disable`, `ssl=false`) is requested on a non-loopback host (`localhost`, `127.0.0.1`, `::1` exempt).
  - `channel_binding`: strip cleanly from the `asyncpg` URL query parameters so managed providers (such as Neon) connect reliably without failing driver initialization.
- Error messages and logs raised during URI validation or connection normalization MUST NEVER expose database passwords or raw credentialed URIs (`SecretStr` / URI redaction).

### `[REQ-03]` Managed PostgreSQL Schema Bootstrap Resilience
- `scripts/init-db.sql` MUST remain idempotent across both self-hosted Docker PostgreSQL (superuser) and managed non-superuser PostgreSQL (e.g., Neon).
- Role creation (`clausecheck_ingest`, `clausecheck_audit_ro`) and `REVOKE`/`GRANT` statements MUST be wrapped in exception handling catching `insufficient_privilege` (logging a SQL `NOTICE`) alongside `undefined_file` / `feature_not_supported` on `CREATE EXTENSION pgaudit`.
- On self-hosted PostgreSQL with role privileges, least-privilege grants (`SELECT, INSERT, UPDATE` for `clausecheck_ingest`; `SELECT` for `clausecheck_audit_ro`) MUST still be applied without regressions.

### `[REQ-04]` Cloud PaaS Hardened Container (`Dockerfile`)
- `Dockerfile` MUST preserve multi-stage build separation, non-root runtime user `clausecheck` (`UID 10001`), `ENVIRONMENT=production`, zero embedded secrets, and `uv sync --frozen --no-dev`.
- Runtime command and `HEALTHCHECK` MUST honor the `PORT` environment variable (defaulting to `8000`) cleanly so PaaS providers (Render) can bind dynamically while validating `/health` accurately on the active port.
- `PORT` MUST be handled safely as a numeric TCP port (default `8000`) without enabling arbitrary command execution or shell interpolation of untrusted inputs.

### `[REQ-05]` Zero-Trust Static Web Playground (`playground/`)
- Provide a self-contained static web UI under `playground/` (`index.html`, `styles.css`, `app.js`, and optional `README` note or clear UI instructions) ready for GitHub Pages deployment with zero build step and zero external dependencies:
  - **CSP & Asset Isolation:** `index.html` MUST declare a strict `<meta http-equiv="Content-Security-Policy" ...>` disallowing third-party scripts (`script-src 'self'`), object embeds (`object-src 'none'`), base URI hijacking (`base-uri 'self'`), and inline script blocks (`unsafe-inline` forbidden for scripts).
  - **DOM XSS Immunity:** All server responses, findings, explanations, signals, warnings, and citations MUST be rendered exclusively via safe DOM nodes (`document.createElement`, `textContent`) — `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, and `new Function` are strictly prohibited.
  - **Secret Hygiene:** The user-supplied `X-API-Key` input MUST use `<input type="password">`, live only in JavaScript memory during the active page session, and MUST NEVER be persisted to `localStorage`, `sessionStorage`, `document.cookie`, or URL parameters.
  - **Endpoint Input Validation:** Allow selecting/editing the API base URL (pre-configured or configurable to `https://...` or loopback `http://localhost:8000` / `http://127.0.0.1:8000`), enforcing scheme validation (`https:` or loopback `http:`) before sending requests with `X-API-Key`.
  - **Audit Workflow UX:**
    - Support `GET /health` warm-up / wake check with clear cold-start feedback.
    - Include at least 3 curated code/manifest presets covering key ClauseCheck scenarios:
      1. *Clean Python Utility (`€0` short-circuit)* — demonstrates zero-cost pre-filter skip (`short_circuited: true`, `MINIMAL`).
      2. *Shadow AI HTTP & Package Detection* — demonstrates Sprint 7 AST HTTP endpoint + `package.json` detection (`HIGH`/`UNACCEPTABLE`).
      3. *EU AI Act High-Risk Biometrics & Dynamic Obfuscation* — demonstrates bi-temporal legal citation grounding + `needs_human_review`.
    - Support adding/editing inline files (`path` + `content`), `tenant_id` (default `acme_corp`), `audit_date` (default `2026-08-02`), `tenant_approved_providers` (default `gemini`), and `force_llm_audit` toggle (`POST /api/v1/audit` strictly matching `AuditHttpRequest` with `extra="forbid"`).
    - Render clear verdict summary (`overall_risk_level`, `short_circuited`, `grounding_status`, `needs_human_review`, `escalation_reasons`, `retrieved_chunks_count`), verified findings (`risk_level`, `source_file:line_number`, `violated_clause_ref`, `chunk_id`, `version_date`, `explanation`, `citation_verified`), prefilter signals, and sanitized error messages (`401`/`403`/`429`/cold-start timeout).

### `[REQ-06]` Security & E2E Verification Coverage
- **Unit tests** MUST verify:
  - `SecuritySettings` CORS validation (empty default, valid origins canonicalized, wildcard `*` rejected, path/query/userinfo rejected, non-loopback `http://` rejected in `production`, loopback `http://` permitted or TLS enforced per policy).
  - `DatabaseManager` / URI helper TLS normalization (`sslmode=require`, `verify-full`, `channel_binding=require`, fail-closed `sslmode=disable` on non-loopback in `production`, loopback `docker compose` URL still works, credential redaction in exceptions).
  - Static AppSec verification of `playground/` (`index.html` + `app.js` contain strict CSP, zero external URLs/CDNs in script/style tags, and zero occurrences of `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `localStorage`, `sessionStorage`, `eval(`, `new Function`).
- **E2E tests (`@pytest.mark.e2e`):** Exercise the real FastAPI app factory with configured `CORS_ALLOWED_ORIGINS`:
  - `OPTIONS` preflight and `POST /api/v1/audit` from an allowed origin receive exact `Access-Control-Allow-Origin` and defensive `SecurityHeadersMiddleware` headers (`nosniff`, `DENY`, `no-store`, `HSTS`).
  - Requests from a disallowed origin DO NOT receive `Access-Control-Allow-Origin`.
  - Unauthenticated / invalid-key / cross-tenant requests return `401`/`403` cleanly with zero leaked `.env` secrets or DB credentials.

---

## 4. Security & Compliance Invariants

1. **Hexagonal Purity (`ADR-0001`):** Zero changes to `src/domain/` or `src/application/` coupling; `tests/unit/test_domain_purity.py` MUST continue passing.
2. **Fail-Closed Auth & Tenant Isolation (`ADR-0008`):** `POST /api/v1/audit` in `production` continues requiring constant-time `X-API-Key` or verified OIDC JWT (`tenant_id` matched against `(tenant_id = :tenant_id OR source_type = 'public_law')`).
3. **Zero CORS Wildcard / Credential Leak:** `allow_credentials=False` and explicit `scheme://host[:port]` origin allowlist prevent cross-origin token theft or reflection attacks.
4. **TLS by Default on Cloud Persistence:** Non-loopback managed PostgreSQL connections fail closed if TLS is explicitly disabled in `production`.
5. **No Stored Secrets or Browser XSS:** `playground/` holds API keys solely in memory and renders all API payloads via text-safe DOM nodes under strict CSP; Gitleaks, `bandit`, and `pip-audit` remain green with zero violations.

---

## 5. Acceptance Criteria

- **`AC-01` (`[REQ-01]` CORS Disabled by Default):** Given default `SecuritySettings` (`cors_allowed_origins=[]`), when `create_app()` handles an `OPTIONS` or `POST` request with any `Origin` header, no `Access-Control-Allow-Origin` header is returned.
- **`AC-02` (`[REQ-01]` Strict Allowlist Enforcement):** Given `ENVIRONMENT="production"`, configuring `CORS_ALLOWED_ORIGINS=["*"]`, `["https://evil.com/path"]`, `["https://user:pass@evil.com"]`, or `["http://public-demo.example"]` raises a validation error; configuring `["https://danielfer092.github.io"]` permits `GET`/`POST`/`OPTIONS` with `Access-Control-Allow-Origin: https://danielfer092.github.io`, `allow_credentials=false`, and preserves `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY` while untrusted origins receive no `Access-Control-Allow-Origin`.
- **`AC-03` (`[REQ-02]` Neon TLS & URI Normalization):** Given `postgresql+asyncpg://user:pass@ep-cool-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require`, `DatabaseManager` strips incompatible query parameters and configures verified TLS via `connect_args["ssl"]` without exposing `pass` on validation failures; given `ENVIRONMENT="production"` and `sslmode=disable` on a non-loopback host, initialization fails closed before opening a connection, whereas local loopback `postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db` continues operating unchanged.
- **`AC-04` (`[REQ-03]` Non-Superuser Schema Bootstrap):** Given `scripts/init-db.sql`, role creation and permission blocks catch `insufficient_privilege` cleanly with `RAISE NOTICE` so managed PostgreSQL runs complete `CREATE TABLE` and HNSW/GIN index creation without failing, while self-hosted PostgreSQL still creates and grants `clausecheck_ingest` and `clausecheck_audit_ro`.
- **`AC-05` (`[REQ-04]` PaaS Container Readiness):** Given `Dockerfile`, runtime keeps non-root user `clausecheck` (`10001`), respects `PORT` (default `8000`) for both `uvicorn` and `HEALTHCHECK`, and validates cleanly with Bandit / container build checks.
- **`AC-06` (`[REQ-05]` Zero-Trust Playground AppSec):** Static tests confirm `playground/index.html` declares strict CSP without `unsafe-inline` scripts or external CDN resources, `playground/app.js` uses zero dangerous sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `localStorage`, `sessionStorage`, `eval`, `new Function`), and includes 3 curated audit presets matching `AuditHttpRequest` (`extra="forbid"`).
- **`AC-07` (`[REQ-06]` E2E Cloud Security Stack):** `uv run pytest tests/e2e -m e2e -v` passes CORS allow/deny, `401`/`403` auth boundary, and zero-secret-leak assertions against the real FastAPI app factory without regressions in existing suites.
