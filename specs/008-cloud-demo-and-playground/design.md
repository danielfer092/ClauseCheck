# Technical Design: Cloud Demo Hardening & Zero-Trust Web Playground (`008-cloud-demo-and-playground`)

## 1. Architecture Layer Mapping (`ADR-0001`)

This sprint extends infrastructure adapters, deployment artifacts, and a decoupled static client **without touching `src/domain/` or `src/application/`**, preserving 100% AST-verified Hexagonal purity.

| Layer | File Path | Action | Responsibility |
| --- | --- | --- | --- |
| **Domain** | `src/domain/**` | None | Untouched. Reuses existing `AuditEngineError`, `InlineRepositoryPayload`, `AuditReport`, and `PrefilterAssessment`. |
| **Application** | `src/application/**` | None | Untouched. |
| **Infrastructure (Config)** | `src/infrastructure/config.py` | Modify | Add `validate_cors_origin()` and `SecuritySettings.cors_allowed_origins` (`CORS_ALLOWED_ORIGINS`) with strict parsing and environment-aware TLS validation. |
| **Infrastructure (API)** | `src/infrastructure/entrypoints/api/app.py` | Modify | Conditionally mount `CORSMiddleware` only when `cors_allowed_origins` is non-empty, placed inside `SecurityHeadersMiddleware`, and forward `environment` to `DatabaseManager`. |
| **Infrastructure (Persistence)** | `src/infrastructure/persistence/postgres/database.py` | Modify | Add `prepare_asyncpg_connection_config()` and wire `environment` into `DatabaseManager.__init__()` for Neon/`asyncpg` TLS translation and fail-closed checks without credential leakage. |
| **Infrastructure (SQL DDL)** | `scripts/init-db.sql` | Modify | Wrap `CREATE ROLE`, `REVOKE ALL`, and `GRANT` statements in an idempotent `DO $$` block catching `insufficient_privilege`. |
| **Container & Env Template** | `Dockerfile`, `.env.example` | Modify | Support dynamic `${PORT:-8000}` cleanly in `CMD` (`exec uvicorn`) and Python `HEALTHCHECK`, and document `CORS_ALLOWED_ORIGINS=`. |
| **Static Playground** | `playground/index.html`, `playground/styles.css`, `playground/app.js` | Create | Zero-dependency static web client for GitHub Pages with strict `<meta>` CSP, `textContent`-only DOM rendering, volatile API key state, and 3 curated presets. |
| **Verification Suites** | `tests/unit/test_cloud_demo_security.py`, `tests/e2e/test_cloud_demo_cors_e2e.py` | Create | Unit, static AppSec (`playground/`), and `@pytest.mark.e2e` FastAPI CORS/auth/TLS verification. |

---

## 2. Domain Models, Value Objects & Exceptions

- **Domain Invariants Preserved:** No new entities, value objects, or exceptions are introduced in `src/domain/`. All validation errors reuse `AuditEngineError` (subclasses `DomainError`).
- **API Request Schema Reused (`src/infrastructure/entrypoints/api/schemas.py`):** `AuditHttpRequest` (`extra="forbid"`) already enforces `tenant_id` (`^[a-zA-Z0-9_-]{1,64}$`), `audit_date`, `tenant_approved_providers`, `inline_payload`, `prefilter_assessment`, and `force_llm_audit`. The Playground constructs strictly conforming JSON payloads.

### `SecuritySettings` & `validate_cors_origin()` (`src/infrastructure/config.py`)

```python
from typing import Annotated, Literal
from urllib.parse import urlsplit
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from domain.exceptions import AuditEngineError

def validate_cors_origin(
    value: str,
    *,
    require_tls_for_non_loopback: bool = False,
) -> str: ...
```

Exact validation rules for `validate_cors_origin`:
1. Strip whitespace and trailing `/`. Reject empty strings with `AuditEngineError`.
2. Reject `"*"` anywhere in the string (`AuditEngineError("Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS.")`).
3. Parse via `urllib.parse.urlsplit(cleaned)`:
   - Scheme MUST be `"http"` or `"https"` (`http` / `https` lowercased).
   - Host MUST be non-empty (`parsed.hostname`).
   - Reject embedded credentials (`parsed.username is not None or parsed.password is not None`).
   - Reject paths (`parsed.path not in ("", "/")`), query strings (`parsed.query != ""`), and fragments (`parsed.fragment != ""`).
   - If `require_tls_for_non_loopback=True` and `scheme == "http"` and `parsed.hostname.lower() not in _LOOPBACK_HOSTS` (where `_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}`): raise `AuditEngineError`.
4. Return normalized `scheme://netloc` (lower-cased scheme and hostname; preserving explicit non-default port cleanly via `parsed.port` when present, e.g., `https://danielfer092.github.io` or `http://127.0.0.1:5500`).

`SecuritySettings` field and validator additions:
- Field:
  ```python
  cors_allowed_origins: Annotated[list[str], NoDecode] = Field(
      default_factory=list,
      validation_alias="CORS_ALLOWED_ORIGINS",
  )
  ```
- `@field_validator("cors_allowed_origins", mode="before")`:
  - Accepts `None` / `""` -> `[]`.
  - Accepts `list[str]` directly.
  - Accepts JSON array string (`'[ "https://..." ]'`) parsed via `json.loads` OR comma-separated string (`"https://a.example, https://b.example"`). Rejects non-string items or invalid JSON structures (`AuditEngineError`).
  - Canonicalizes each non-empty item via `validate_cors_origin(item, require_tls_for_non_loopback=False)` and deduplicates while preserving order.
- `@model_validator(mode="after")` (`_validate_cors_for_environment`):
  - If `self.environment == "production"`, re-validates every entry with `validate_cors_origin(origin, require_tls_for_non_loopback=True)`.

---

## 3. Ports & Module Contracts

No changes to `src/domain/ports/`. Exact infrastructure contracts added or updated:

### A. FastAPI CORS Middleware Ordering (`src/infrastructure/entrypoints/api/app.py`)

In `create_app(...)`:
1. Conditionally add `fastapi.middleware.cors.CORSMiddleware` **before** adding `SecurityHeadersMiddleware` ONLY when `active_security_settings.cors_allowed_origins` is non-empty:
   ```python
   if active_security_settings.cors_allowed_origins:
       app.add_middleware(
           CORSMiddleware,
           allow_origins=active_security_settings.cors_allowed_origins,
           allow_methods=["GET", "POST", "OPTIONS"],
           allow_headers=["Content-Type", "X-API-Key", "Authorization"],
           allow_credentials=False,
       )
   app.add_middleware(
       SecurityHeadersMiddleware,
       enable_hsts=is_production and active_security_settings.enable_hsts,
   )
   ```
   *Why ordering matters:* Starlette wraps middleware LIFO (`add_middleware` called last runs outermost on requests/responses). Registering `CORSMiddleware` before `SecurityHeadersMiddleware` guarantees `SecurityHeadersMiddleware` executes on every response — including CORS preflight `200`/`400` responses — preserving `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security`.
2. Inside `_resolve_use_case()`:
   ```python
   db_manager = DatabaseManager(
       persistence_cfg.database_url,
       environment=active_security_settings.environment,
   )
   ```

### B. Managed PostgreSQL TLS & URI Normalization (`src/infrastructure/persistence/postgres/database.py`)

```python
def prepare_asyncpg_connection_config(
    database_url: str,
    *,
    environment: Literal["production", "development"] = "production",
) -> tuple[URL, dict[str, Any]]: ...
```

Exact behavior:
1. Parse `database_url` with `sqlalchemy.engine.url.make_url(database_url)` inside `try/except Exception` (raising `AuditEngineError("Invalid DATABASE_URL format.")` with **zero URL or password content interpolated**).
2. Inspect `query = dict(parsed_url.query)` (case-insensitive handling of keys `sslmode`, `ssl`, `channel_binding`):
   - Extract `sslmode` (lowercased, stripped) and `ssl_param` (lowercased, stripped); remove `channel_binding` and `sslmode` from `sanitized_query` because `asyncpg.connect()` rejects both libpq keywords.
   - Resolve `is_loopback = (parsed_url.host or "").strip("[]").lower() in {"localhost", "127.0.0.1", "::1"}`.
   - Enforce TLS rules:
     - If `sslmode in {"require", "verify-ca", "verify-full"}` or `ssl_param in {"require", "true", "1", "yes"}`:
       remove raw `ssl` string from `sanitized_query` and set `connect_args["ssl"] = ssl.create_default_context()` (enforcing strict system CA verification & hostname check).
     - Else if `sslmode in {"disable", "allow", "prefer"}` or `ssl_param in {"disable", "false", "0", "no"}`:
       - If `environment == "production"` and not `is_loopback`: raise `AuditEngineError("Insecure PostgreSQL TLS configuration is forbidden for non-loopback hosts in production.")` (zero credentials in error).
       - If `sslmode == "disable"` or `ssl_param in {"disable", "false", "0", "no"}` (development or loopback): remove `ssl` and leave TLS disabled (`connect_args = {}`).
     - Else if `sslmode` or `ssl_param` is present with any unrecognized value:
       raise `AuditEngineError("Unsupported PostgreSQL sslmode/ssl parameter.")`.
3. Rebuild `clean_url = parsed_url.set(query=sanitized_query)` and return `(clean_url, connect_args)`.
4. `DatabaseManager.__init__`:
   ```python
   def __init__(
       self,
       database_url: str,
       *,
       echo: bool = False,
       environment: Literal["production", "development"] = "production",
   ) -> None:
       clean_url, connect_args = prepare_asyncpg_connection_config(
           database_url,
           environment=environment,
       )
       self._engine = create_async_engine(
           clean_url,
           echo=echo,
           pool_pre_ping=True,
           connect_args=connect_args,
       )
   ```
   *(Note: passing SQLAlchemy `URL` object avoids re-exposing password strings via `str(clean_url)` and masks password automatically in SQLAlchemy `__repr__`.)*

### C. Static Web Playground Client Contracts (`playground/app.js`)

- `validateApiBaseUrl(rawUrl: string) -> string`:
  - Trims whitespace and trailing slashes.
  - Parses via `new URL(trimmed)`.
  - Allows ONLY `https:` OR `http:` strictly when `url.hostname` is `localhost` or `127.0.0.1` (`http://[::1]` also accepted). Rejects any other `http:` origin, `javascript:`, `file:`, credentials (`url.username || url.password`), query strings, or hash fragments.
- `buildAuditRequestPayload(state) -> object`:
  - Produces exact `AuditHttpRequest` JSON (`tenant_id`, `audit_date`, `tenant_approved_providers`, `inline_payload: { repository_name, files: [{ path, content }] }`, `force_llm_audit`) — zero extra keys (`extra="forbid"` safe).
- `PRESETS`: 3 curated read-only templates (`clean-utility`, `shadow-ai-evasion`, `biometric-obfuscation`) reflecting real ClauseCheck scenarios.
- `renderAuditReport(report)` / `renderTextList(...)`:
  - Uses ONLY `document.createElement`, `textContent`, `className`, and `replaceChildren`. Strictly zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`.
- Key Storage:
  - API key read directly from `apiKeyInput.value` inside the audit request handler; never written to `localStorage`, `sessionStorage`, cookies, or `window.location`.

---

## 4. Persistence, Container & Playground Contracts

### SQL Schema Bootstrap (`scripts/init-db.sql`)

```sql
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_ingest') THEN
        CREATE ROLE clausecheck_ingest NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_audit_ro') THEN
        CREATE ROLE clausecheck_audit_ro NOLOGIN;
    END IF;
    REVOKE ALL ON TABLE normative_chunks FROM PUBLIC;
    GRANT SELECT, INSERT, UPDATE ON TABLE normative_chunks TO clausecheck_ingest;
    GRANT SELECT ON TABLE normative_chunks TO clausecheck_audit_ro;
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Insufficient privilege for role management/grants; assuming managed database role.';
END
$$;
```
*(Self-contained `DO $$ ... $$;` block parses cleanly in `_split_sql_statements` thanks to dollar-quote tracking.)*

### Container Runtime & Healthcheck (`Dockerfile`)

```dockerfile
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = int(os.environ.get('PORT', '8000')); assert 1 <= port <= 65535; urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"]

CMD ["sh", "-c", "exec uvicorn infrastructure.entrypoints.api.app:create_app --factory --host 0.0.0.0 --port \"${PORT:-8000}\""]
```
- Preserves non-root `USER clausecheck` (`UID 10001`), `ENVIRONMENT=production`, `uv sync --frozen --no-dev`, and zero shell invocation inside `HEALTHCHECK`.

### Playground CSP Meta Tag (`playground/index.html`)

```html
<meta
  http-equiv="Content-Security-Policy"
  content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src https: http://127.0.0.1:* http://localhost:* http://[::1]:*; base-uri 'self'; form-action 'none'; object-src 'none'"
/>
```
*(Note: `frame-ancestors` is omitted from the `<meta>` tag intentionally because HTML specs ignore `frame-ancestors` outside HTTP response headers; all scripts and styles live exclusively in external `app.js` and `styles.css` files so `'unsafe-inline'` is completely avoided.)*

---

## 5. ADR Assessment

No new ADR (`ADR-0010`) is required: Sprint 8 adds configuration/deployment compatibility within existing trust boundaries defined in [`ADR-0008`](../../docs/adr/0008-cloud-auth-siem-and-llmops-evaluation.md) (`CORS_ALLOWED_ORIGINS` allowlist, TLS for managed Postgres, static zero-trust client) without modifying `src/domain/`, `src/application/`, storage models, or LLM guardrail boundaries.

---

## 6. Traceability Matrix

| Req ID | Acceptance Criteria | Target Module(s) / Symbols | Planned Verification Test |
| --- | --- | --- | --- |
| `[REQ-01]` | `AC-01`, `AC-02` | `src/infrastructure/config.py` (`validate_cors_origin`, `SecuritySettings.cors_allowed_origins`); `src/infrastructure/entrypoints/api/app.py` (`CORSMiddleware` + `SecurityHeadersMiddleware`) | `tests/unit/test_cloud_demo_security.py` + `tests/e2e/test_cloud_demo_cors_e2e.py` |
| `[REQ-02]` | `AC-03` | `src/infrastructure/persistence/postgres/database.py` (`prepare_asyncpg_connection_config`, `DatabaseManager.__init__`); `app.py` (`_resolve_use_case`) | `tests/unit/test_cloud_demo_security.py` |
| `[REQ-03]` | `AC-04` | `scripts/init-db.sql` (idempotent `DO $$ ... EXCEPTION WHEN insufficient_privilege` block + `_split_sql_statements` parse test) | `tests/unit/test_cloud_demo_security.py` (+ existing PG integration suite) |
| `[REQ-04]` | `AC-05` | `Dockerfile` (`CMD exec uvicorn`, Python `PORT` `HEALTHCHECK`) | `tests/unit/test_cloud_demo_security.py` (Dockerfile assertion) |
| `[REQ-05]` | `AC-06` | `playground/index.html`, `playground/styles.css`, `playground/app.js` (`validateApiBaseUrl`, `PRESETS`, `renderAuditReport`) | `tests/unit/test_cloud_demo_security.py` (CSP, zero external CDN, zero dangerous DOM/storage sinks, `AuditHttpRequest` preset validation) |
| `[REQ-06]` | `AC-07` | `tests/unit/test_cloud_demo_security.py`, `tests/e2e/test_cloud_demo_cors_e2e.py` | `uv run pytest -v`, `uv run pytest tests/e2e -m e2e -v`, `uv run pytest tests/unit/test_domain_purity.py -v`, `uv run bandit -c pyproject.toml -r src -ll`, `uv run pip-audit --strict --skip-editable` |
