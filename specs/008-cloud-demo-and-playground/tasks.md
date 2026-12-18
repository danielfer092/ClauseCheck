# Task Breakdown: Cloud Demo Hardening & Zero-Trust Web Playground (`008-cloud-demo-and-playground`)

Sequential TDD tasks ordered cleanly across configuration, persistence, SQL bootstrap, container packaging, static Playground client, and full-stack E2E security gates (`RED -> GREEN -> REFACTOR`).

---

- [x] **TASK-01:** Strict Allowlisted CORS Configuration & FastAPI Middleware Wiring
  - **Files:** `src/infrastructure/config.py`, `src/infrastructure/entrypoints/api/app.py`, `.env.example`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-01]` (`AC-01`, `AC-02`)
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_cloud_demo_security.py` verifying default `CORS_ALLOWED_ORIGINS=[]` mounts no `CORSMiddleware` (no `Access-Control-Allow-Origin` on `OPTIONS`/`POST`), JSON/CSV/list parsing, origin canonicalization preserving IPv6 brackets (`http://[::1]:5500`), rejection of `*`, paths, query strings, fragments, embedded credentials, and non-loopback `http://` in `ENVIRONMENT="production"`, allowed-origin headers (`allow_credentials=False`, `GET`/`POST`/`OPTIONS`, `Content-Type`/`X-API-Key`/`Authorization`), and `SecurityHeadersMiddleware` outermost execution (`nosniff`, `DENY`, `no-store`, `CSP`, `HSTS`).
    - **GREEN:** Implement `validate_cors_origin()` and `SecuritySettings.cors_allowed_origins` (`Annotated[list[str], NoDecode]`) in `src/infrastructure/config.py`, mount `CORSMiddleware` conditionally **before** `SecurityHeadersMiddleware` in `create_app()`, forward `environment=active_security_settings.environment` to `DatabaseManager` inside `_resolve_use_case()`, and document `CORS_ALLOWED_ORIGINS=` in `.env.example`.
    - **REFACTOR:** Enforce strict `mypy` typing, remove duplication across URL/origin validators, and verify no secrets or raw credentials appear in validation errors.
  - **Verification:** `uv run pytest tests/unit/test_cloud_demo_security.py -k cors -v`, `uv run mypy src`, `uv run ruff check .`

- [x] **TASK-02:** Managed PostgreSQL TLS Compatibility (`asyncpg` / Neon)
  - **Files:** `src/infrastructure/persistence/postgres/database.py`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-02]` (`AC-03`)
  - **TDD Steps:**
    - **RED:** Write unit tests in `tests/unit/test_cloud_demo_security.py` covering Neon-style URIs (`?sslmode=require&channel_binding=require`), `verify-ca`/`verify-full` mapping to `ssl.SSLContext`, unknown `sslmode` rejection, fail-closed `AuditEngineError` on `sslmode=disable|allow|prefer` or `ssl=false` for non-loopback hosts in `ENVIRONMENT="production"`, preservation of local `localhost:5432` connections, and zero password leakage in exception messages.
    - **GREEN:** Implement `prepare_asyncpg_connection_config()` using `sqlalchemy.engine.url.make_url()` and `ssl.create_default_context()` in `src/infrastructure/persistence/postgres/database.py`, and update `DatabaseManager.__init__(..., environment="production")` to pass `(clean_url, connect_args)` into `create_async_engine`.
    - **REFACTOR:** Ensure error handling never formats raw credentialed URLs and passes `mypy --strict` + `ruff`.
  - **Verification:** `uv run pytest tests/unit/test_cloud_demo_security.py -k "tls or asyncpg or neon" -v`, `uv run mypy src`, `uv run ruff check .`

- [x] **TASK-03:** Managed PostgreSQL Idempotent Role Bootstrap (`scripts/init-db.sql`)
  - **Files:** `scripts/init-db.sql`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-03]` (`AC-04`)
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_cloud_demo_security.py` asserting `_split_sql_statements` parses `scripts/init-db.sql` cleanly and that `CREATE ROLE` / `REVOKE ALL` / `GRANT` live inside an exception-handled `DO $$ ... EXCEPTION WHEN insufficient_privilege THEN RAISE NOTICE ... END $$;` block while retaining `clausecheck_ingest` and `clausecheck_audit_ro` least-privilege grants.
    - **GREEN:** Wrap lines 94–107 of `scripts/init-db.sql` inside the idempotent `DO $$` exception block.
    - **REFACTOR:** Re-check SQL compatibility with `DatabaseManager.init_schema()`.
  - **Verification:** `uv run pytest tests/unit/test_cloud_demo_security.py -k init_db -v`

- [x] **TASK-04:** Cloud PaaS Hardened Container (`Dockerfile`)
  - **Files:** `Dockerfile`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-04]` (`AC-05`)
  - **TDD Steps:**
    - **RED:** Add unit assertions in `tests/unit/test_cloud_demo_security.py` verifying `Dockerfile` keeps multi-stage separation, non-root `USER clausecheck` (`10001`), `ENVIRONMENT=production`, `CMD ["sh", "-c", "exec uvicorn ... --port \"${PORT:-8000}\""]`, and pure-Python `HEALTHCHECK` parsing `PORT` (`1 <= port <= 65535`) with zero shell execution.
    - **GREEN:** Update `HEALTHCHECK` and `CMD` in `Dockerfile`.
    - **REFACTOR:** Confirm zero embedded secrets and clean multi-stage layer copy rules.
  - **Verification:** `uv run pytest tests/unit/test_cloud_demo_security.py -k dockerfile -v`

- [x] **TASK-05:** Zero-Trust Static Web Playground (`playground/`)
  - **Files:** `playground/index.html`, `playground/styles.css`, `playground/app.js`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-05]` (`AC-06`)
  - **TDD Steps:**
    - **RED:** Add static AppSec tests in `tests/unit/test_cloud_demo_security.py` checking `playground/index.html` declares strict `<meta http-equiv="Content-Security-Policy">` without `unsafe-inline` scripts or external CDN URLs, `playground/app.js` contains zero dangerous sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`, `localStorage`, `sessionStorage`, `document.cookie`), `X-API-Key` uses `<input type="password">`, and all 3 curated presets conform strictly to `AuditHttpRequest` (`extra="forbid"`).
    - **GREEN:** Create `playground/index.html`, `playground/styles.css`, and `playground/app.js` implementing `validateApiBaseUrl()` (`https:` or loopback `http:`), `/health` cold-start ping, 3 curated presets (*Clean €0*, *Shadow AI HTTP + package.json*, *Biometrics + Dynamic Obfuscation*), inline file editor, and DOM-safe (`document.createElement` / `textContent` / `replaceChildren`) verdict rendering.
    - **REFACTOR:** Verify zero inline `<script>` / `style="..."` attributes and clear sanitized error handling (`401`/`403`/`429`/network errors).
  - **Verification:** `uv run pytest tests/unit/test_cloud_demo_security.py -k playground -v`

- [x] **TASK-06:** Full-Stack E2E CORS & Auth Security Suite + Sprint 8 Verification Gate
  - **Files:** `tests/e2e/test_cloud_demo_cors_e2e.py`, `tests/unit/test_cloud_demo_security.py`
  - **Covers:** `[REQ-06]` (`AC-01`–`AC-07`)
  - **TDD Steps:**
    - **RED:** Write `@pytest.mark.e2e` tests in `tests/e2e/test_cloud_demo_cors_e2e.py` exercising real `create_app()` with `CORS_ALLOWED_ORIGINS` set: verifying allowed-origin `OPTIONS` preflight + `POST /api/v1/audit` short-circuit returns exact `Access-Control-Allow-Origin` + `SecurityHeadersMiddleware` headers (`nosniff`, `DENY`, `no-store`, `HSTS`), disallowed origins omit `Access-Control-Allow-Origin`, invalid/missing `X-API-Key` and tenant mismatches return `401`/`403` cleanly with zero secret leakage, and deterministic cleanup runs in `finally`.
    - **GREEN:** Run full static, AppSec, purity, unit, integration, and `@pytest.mark.e2e` verification gates until every check passes cleanly.
    - **REFACTOR:** Clean up any lint/type/test rough edges across Sprint 8 changes.
  - **Verification:** `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src --enable-error-code deprecated`, `uv run pytest tests/unit/test_domain_purity.py -v`, `uv run bandit -c pyproject.toml -r src -ll`, `uv run pip-audit --strict --skip-editable`, `uv run pytest -v`, `uv run pytest tests/e2e -m e2e -v`
