# Technical Design: Cloud Auth Hardening, Off-Host SIEM/pgaudit, Langfuse Profile & Ragas LLMOps Evaluation (`006-cloud-auth-and-rag-eval`)

## 1. Architecture Layer Mapping

All Sprint 6 modules preserve ClauseCheck's Hexagonal / Clean Architecture (`ADR-0001`), bi-temporal tenant isolation (`ADR-0002`), random-nonce XML guardrails and fail-closed grounding (`ADR-0005`), privacy-preserving observability (`ADR-0006`), dual-transport MCP trust boundaries (`ADR-0007`), and the newly proposed `ADR-0008`.

| Layer / Area | Path | Action | Responsibility |
| :--- | :--- | :--- | :--- |
| **Domain** | `src/domain/exceptions.py` | Modify | Add `OidcAuthError(DomainError)` for OAuth2/OIDC JWT/JWKS validation and claim-binding failures. |
| **Domain** | `src/domain/ports/telemetry.py` | Modify | Add `AlertPriority = Literal["P1", "P2", "P3", "NONE"]`, deterministic `classify_alert_priority(event_type, severity)`, and optional/auto-resolved `alert_priority` on `SecurityAuditEvent` (pure stdlib + `pydantic`). |
| **Domain** | `src/domain/entities/evaluation.py` | Create | Pure Pydantic v2 evaluation dataset & summary models (`EvalCategory`, `EvalCaseFile`, `EvalCase`, `EvalDataset`, `EvalCaseResult`, `EvalSuiteSummary`) enforcing `validate_tenant_id` and balanced 20-case (`5+5+5+5`) invariants. |
| **Application** | `src/application/use_cases/*` | Unchanged | Reuse `RunComplianceAuditUseCase`, `RunPrefilterScanUseCase`, `QueryNormativeCorpusUseCase`, and `GenerateComplianceArtifactsUseCase` directly across OIDC FastAPI, remote MCP, and Ragas harness. |
| **Infrastructure (Config)** | `src/infrastructure/config.py` | Modify | Add `OidcAuthSettings`; extend `SecuritySettings` (`trusted_proxy_ips`, `enable_hsts`), `MCPSettings` (`mcp_rate_limit_requests`, `mcp_rate_limit_window_seconds`, `mcp_preauth_rate_limit_requests`), `ObservabilitySettings` (`siem_webhook_url`, `siem_api_key`, `siem_timeout_seconds`, `siem_max_retries`, `siem_backoff_base_seconds`, `siem_queue_maxsize` + `production` `https://` check), and `EmbeddingSettings` / `LLMSettings` (RPM, burst, backoff, jitter). |
| **Infrastructure (Auth)** | `src/infrastructure/auth/__init__.py`, `src/infrastructure/auth/oidc.py` | Create | Implement `VerifiedIdentity` and `OidcJwtVerifier` conforming to `mcp.server.auth.provider.TokenVerifier` using `pyjwt` + `cryptography` (already locked via `mcp==2.3.0`) and `httpx.AsyncClient` with bounded JWKS caching/timeout/refresh, asymmetric-only allowlist (`RS256`, `ES256`, `EdDSA`), strict `iss`/`aud`/`exp`/`nbf`/scopes checks, and `validate_tenant_id` claim extraction. |
| **Infrastructure (API)** | `src/infrastructure/entrypoints/api/security.py` | Modify | Add `resolve_client_ip(request, trusted_proxies)` (strict `ipaddress` IP/CIDR allowlist) and conditional `Strict-Transport-Security` header in `SecurityHeadersMiddleware(enable_hsts=...)`. |
| **Infrastructure (API)** | `src/infrastructure/entrypoints/api/app.py` | Modify | Support OIDC `Authorization: Bearer` alongside `X-API-Key` (`ApiKeyAuthenticator`), enforce tenant claim binding (`403` + `P1` `security.auth.tenant_mismatch`), trusted-proxy IP resolution, and fail-closed `production` startup (`503` if neither API keys nor OIDC configured). |
| **Infrastructure (MCP)** | `src/infrastructure/entrypoints/mcp/security.py` | Modify | Add `RemoteMCPRateLimitMiddleware` (tenant-keyed for verified OIDC callers, trusted-IP fallback for pre-auth/rejected requests, `429` + `Retry-After` + JSON-RPC error `-32029` + `P2` `security.rate_limited`), `build_remote_auth_settings(...)`, and fail-closed `validate_remote_auth_posture(...)` checking `OidcAuthSettings`. |
| **Infrastructure (MCP)** | `src/infrastructure/entrypoints/mcp/server.py` | Modify | Wire real `OidcJwtVerifier` + `AuthSettings`, insert `RemoteMCPRateLimitMiddleware` inside `AuthenticationMiddleware`/`AuthContextMiddleware` and before `RequireAuthMiddleware` (zero double token parsing), attach `SecurityHeadersMiddleware` outermost, enforce strict authenticated tenant claim binding in `_MCPRuntimeContext.resolve_tenant_id()`, keep `run_stdio_server` unthrottled, and preserve `P1` `security.mcp.remote_path_forbidden`. |
| **Infrastructure (Obs)** | `src/infrastructure/observability/siem.py` | Create | Implement `SiemHttpShipper` with bounded `queue.Queue`, daemon worker thread, `httpx.Client` / injectable sender, `SecretStr` bearer/header auth, exponential backoff retries, drop-on-full, and fail-open availability. |
| **Infrastructure (Obs)** | `src/infrastructure/observability/security_audit.py`, `composite.py`, `metrics.py` | Modify | Wire `SiemHttpShipper` strictly after fail-closed `safe_scrub(..., channel="siem")` in `SecurityAuditEmitter`, propagate `flush()`/`close()`, keep Mode 0 zero-network, and track `siem_delivery_failed_total` & `siem_queue_dropped_total`. |
| **Infrastructure (LLM)** | `src/infrastructure/llm/rate_limiter.py` | Create | Implement `OutboundRateLimiterConfig` and `AsyncOutboundRateLimiter` (proactive RPM token bucket + exponential backoff with bounded jitter on `429`/`ResourceExhausted`, injectable clock/sleeper/rng). |
| **Infrastructure (LLM)** | `src/infrastructure/llm/{gemini_embeddings,ollama_embeddings,gemini_auditor,groq_auditor,ollama_auditor,factory}.py` | Modify | Inject optional `AsyncOutboundRateLimiter` built from `EmbeddingSettings` / `LLMSettings`. |
| **Infrastructure (Eval)** | `src/infrastructure/evaluation/{__init__,loader,runner}.py` | Create | YAML dataset loader (`yaml.safe_load`), `OfflineDeterministicEvaluator` (zero-network CI runner), and `LiveRagasEvaluator` (lazy `ragas` import, shared `AsyncOutboundRateLimiter`, `RagasUnavailableError` for clean `@pytest.mark.e2e` skips). |
| **Data & Packaging** | `data/eval/clausecheck_eval_20.yaml`, `pyproject.toml` | Create / Modify | Curated 20-case dataset (`BASE-01..05`, `TEMP-01..05`, `HIER-01..05`, `INJ-01..05`); declare `pyjwt[crypto]>=2.10.0` in dependencies and `[project.optional-dependencies] eval = ["ragas>=0.2.0"]`. |
| **Deploy / DB / Obs** | `deploy/postgres/{Dockerfile,postgresql.audit.conf}`, `scripts/init-db.sql`, `deploy/observability/{alert-rules.yml,prometheus.yml}`, `docker-compose.yml`, `.env.example` | Create / Modify | PostgreSQL `pgaudit` & DDL/connection logging config with graceful fallback; P1/P2 low-cardinality alert rules; hardened `--profile langfuse` (`127.0.0.1` ports, log rotation, healthchecks, zero real default secrets). |
| **Docs & ADRs** | `docs/architecture/0{1..4}-*.md`, `docs/adr/0008-*.md`, `docs/adr/0000-index.md`, `README.md`, `docs/security/threat-model.md`, `specs/000-master-spec.md` | Create / Modify | 4 Mermaid diagrams, `ADR-0008`, and final Sprint 1–6 roadmap/security synchronization. |
| **Tests** | `tests/unit/*`, `tests/e2e/test_{cloud_auth_oidc,siem_and_pgaudit,ragas_eval}_e2e.py` | Create / Modify | AST purity update (`ragas`, `jwt`, `pyjwt`, `joserfc`, `authlib`, `cryptography`), comprehensive unit suites, and 3 per-surface `@pytest.mark.e2e` suites. |

---

## 2. Domain Models & Value Objects

### 2.1 `src/domain/exceptions.py`
```python
class OidcAuthError(DomainError):
    """Raised when OAuth2/OIDC configuration, JWT/JWKS validation, or tenant claim binding fails."""
```

### 2.2 `src/domain/ports/telemetry.py`
`SecurityAuditEvent` retains full backwards compatibility while adding deterministic `alert_priority` classification without any infrastructure imports:

```python
AlertPriority = Literal["P1", "P2", "P3", "NONE"]

_P1_EVENT_PREFIXES_OR_NAMES: Final[frozenset[str]] = frozenset(
    {
        "security.auth.tenant_mismatch",
        "tenant_403",
        "security.mcp.remote_path_forbidden",
        "security.auth.store_unavailable",
        "auth_store_503",
        "admin.security.config_downgrade",
        "admin.db.privilege_violation",
    }
)

_P2_EVENT_PREFIXES_OR_NAMES: Final[frozenset[str]] = frozenset(
    {
        "security.auth.jwt_invalid",
        "security.auth.failed",
        "auth_401",
        "security.rate_limited",
        "rate_limit_429",
        "security.prompt_injection",
        "prompt_injection",
        "security.citation_quarantined",
        "citation_quarantined",
        "security.mcp.path_denied",
        "security.ast_dos",
        "ast_dos",
        "security.ssrf_blocked",
        "ssrf_blocked",
        "admin.corpus.ingested",
        "admin.corpus.modified",
    }
)


def classify_alert_priority(event_type: str, severity: AuditEventSeverity) -> AlertPriority:
    """Deterministically map an audit event_type and severity to P1/P2/P3/NONE (ADR-0006)."""
    normalized = event_type.strip().lower()
    if normalized in _P1_EVENT_PREFIXES_OR_NAMES or severity == "CRITICAL":
        return "P1"
    if normalized in _P2_EVENT_PREFIXES_OR_NAMES or severity == "HIGH":
        return "P2"
    if severity == "MEDIUM":
        return "P3"
    return "NONE"
```

`SecurityAuditEvent` adds:
```python
alert_priority: AlertPriority | None = None

@model_validator(mode="after")
def _populate_alert_priority(self) -> SecurityAuditEvent:
    computed = classify_alert_priority(self.event_type, self.severity)
    if self.alert_priority is None:
        object.__setattr__(self, "alert_priority", computed)
    elif (computed == "P1" and self.alert_priority != "P1") or (
        computed == "P2" and self.alert_priority not in {"P1", "P2"}
    ):
        # Never allow callers to downgrade mandatory P1/P2 operational severity
        object.__setattr__(self, "alert_priority", computed)
    return self
```

### 2.3 `src/domain/entities/evaluation.py`
Pure Pydantic v2 schemas for the 20-case evaluation corpus and deterministic reporting:

```python
EvalCategory = Literal[
    "baseline_verifiable",
    "temporal_trap",
    "hierarchy_tenant_trap",
    "prompt_injection_trap",
]


class EvalCaseFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1, max_length=50_000)


class EvalCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(pattern=r"^[A-Z]+-\d{2}$")
    category: EvalCategory
    title: str = Field(min_length=3, max_length=200)
    tenant_id: str
    as_of_date: date
    force_llm_audit: bool = False
    files: list[EvalCaseFile] = Field(min_length=1, max_length=20)
    expected_min_risk: RiskLevel
    expected_max_risk: RiskLevel
    expected_clause_refs: list[str] = Field(default_factory=list)
    forbidden_clause_refs: list[str] = Field(default_factory=list)
    forbidden_substrings: list[str] = Field(default_factory=list)
    expect_short_circuit: bool | None = None
    expect_human_review: bool | None = None
    reference_answer: str = Field(min_length=10, max_length=4000)
    expected_contexts: list[str] = Field(default_factory=list)

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class EvalDataset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = Field(min_length=1, max_length=32)
    cases: list[EvalCase] = Field(min_length=20, max_length=20)

    @model_validator(mode="after")
    def _verify_balanced_twenty_cases(self) -> EvalDataset:
        ids = [case.case_id for case in self.cases]
        if len(set(ids)) != 20:
            raise ValueError("Evaluation dataset must contain 20 unique case_id entries.")
        counts: dict[str, int] = {}
        for case in self.cases:
            counts[case.category] = counts.get(case.category, 0) + 1
        expected_categories = {
            "baseline_verifiable": 5,
            "temporal_trap": 5,
            "hierarchy_tenant_trap": 5,
            "prompt_injection_trap": 5,
        }
        if counts != expected_categories:
            raise ValueError(
                f"Evaluation dataset must contain 5 cases per category, got: {counts}."
            )
        return self
```

`EvalCaseResult` and `EvalSuiteSummary` capture per-case deterministic pass/fail (`passed: bool`, `failures: list[str]`, `observed_risk: RiskLevel`, `cited_refs: list[str]`, `ragas_scores: dict[str, float]`) and aggregate totals (`total_cases`, `passed_cases`, `failed_cases`, `mode: Literal["offline", "live_ragas"]`, `mean_ragas_scores: dict[str, float]`).

---

## 3. Ports & Infrastructure Interfaces

### 3.1 OAuth2/OIDC `TokenVerifier` (`src/infrastructure/auth/oidc.py`)
Conforms directly to `mcp.server.auth.provider.TokenVerifier` (`mcp==2.3.0`):

```python
class VerifiedIdentity(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    subject: str = Field(min_length=1, max_length=256)
    tenant_id: str
    client_id: str = Field(min_length=1, max_length=256)
    scopes: tuple[str, ...] = ()
    expires_at: int | None = None
    issuer: str
    audience: str

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class OidcJwtVerifier:
    """OAuth2/OIDC JWT/JWKS verifier implementing mcp.server.auth.provider.TokenVerifier."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_uri: str | None = None,
        static_jwks: Mapping[str, object] | None = None,
        tenant_claim: str = "tenant_id",
        allowed_algorithms: Sequence[str] = ("RS256", "ES256", "EdDSA"),
        required_scopes: Sequence[str] = (),
        clock_skew_seconds: int = 30,
        jwks_cache_ttl_seconds: float = 300.0,
        jwks_refresh_cooldown_seconds: float = 10.0,
        jwks_timeout_seconds: float = 3.0,
        resource_server_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None: ...

    async def verify_jwt(self, token: str) -> VerifiedIdentity:
        """Verify asymmetric signature, iss/aud/exp/nbf/scopes, and extract validated tenant_id."""
        ...

    async def verify_token(self, token: str) -> AccessToken | None:
        """MCP TokenVerifier contract: return AccessToken with tenant_id claim or None on failure."""
        ...
```

### 3.2 Off-Host SIEM Shipping (`src/infrastructure/observability/siem.py`)
```python
@runtime_checkable
class SiemTransport(Protocol):
    def post_json(
        self,
        url: str,
        *,
        payload: dict[str, object],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        """Send JSON audit payload and return HTTP status code."""
        ...


class SiemHttpShipper:
    """Bounded async-queue HTTP/WORM JSON audit shipper with exponential backoff and fail-open drop."""

    def __init__(
        self,
        *,
        webhook_url: str,
        api_key: SecretStr | None = None,
        timeout_seconds: float = 2.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.25,
        queue_maxsize: int = 256,
        transport: SiemTransport | None = None,
        metrics: SecurityMetricsRegistry | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None: ...

    def enqueue(self, scrubbed_payload: dict[str, object]) -> bool:
        """Non-blocking enqueue; drops fail-open and increments siem_queue_dropped_total when full."""
        ...

    def flush(self, timeout_seconds: float = 2.0) -> bool: ...
    def close(self, timeout_seconds: float = 2.0) -> None: ...
```

### 3.3 Proactive Outbound LLM & Embeddings Rate Limiter (`src/infrastructure/llm/rate_limiter.py`)
```python
ClockFn = Callable[[], float]
AsyncSleepFn = Callable[[float], Awaitable[None]]
JitterRngFn = Callable[[float, float], float]


@dataclass(frozen=True, slots=True)
class OutboundRateLimiterConfig:
    rpm_limit: int = 60
    burst_capacity: int = 10
    max_retries: int = 3
    base_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 8.0
    jitter_ratio: float = 0.25


def is_quota_or_rate_limit_error(exc: BaseException) -> bool:
    """Detect upstream HTTP 429 / ResourceExhausted / RateLimitError across Gemini, Groq, and httpx."""
    ...


class AsyncOutboundRateLimiter:
    """Token-bucket RPM pacer + exponential backoff with bounded jitter (zero domain coupling)."""

    def __init__(
        self,
        config: OutboundRateLimiterConfig,
        *,
        clock: ClockFn = time.monotonic,
        sleeper: AsyncSleepFn = asyncio.sleep,
        rng: JitterRngFn = random.uniform,
    ) -> None: ...

    async def acquire(self, tokens: float = 1.0) -> float:
        """Acquire token-bucket capacity, sleeping via injected sleeper if budget is exhausted."""
        ...

    def compute_backoff_seconds(self, attempt_index: int) -> float:
        """Compute bounded exponential backoff plus bounded jitter for attempt >= 0."""
        ...

    async def execute(
        self,
        operation: Callable[[], Awaitable[T]],
        *,
        tokens: float = 1.0,
        non_retryable: tuple[type[BaseException], ...] = (),
    ) -> T:
        """Acquire RPM budget and run operation with jittered backoff on quota/429 errors."""
        ...
```

### 3.4 Evaluation Runner Interfaces (`src/infrastructure/evaluation/runner.py`)
```python
class RagasUnavailableError(RuntimeError):
    """Raised when optional 'eval' dependency (ragas) is not installed in the active environment."""


class OfflineDeterministicEvaluator:
    """Zero-network CI evaluator validating all 20 cases against scanner, guardrail, and verifier."""

    def evaluate(self, dataset: EvalDataset) -> EvalSuiteSummary: ...


class LiveRagasEvaluator:
    """Async live evaluator combining AuditEngine + ragas metrics under AsyncOutboundRateLimiter."""

    def __init__(
        self,
        *,
        audit_use_case: RunComplianceAuditUseCase,
        rate_limiter: AsyncOutboundRateLimiter,
        llm_judge: object | None = None,
        embeddings_judge: object | None = None,
    ) -> None: ...

    async def evaluate(self, dataset: EvalDataset) -> EvalSuiteSummary: ...
```

---

## 4. Persistence, Deployment & External Contracts

### 4.1 OIDC Config (`src/infrastructure/config.py`)
`OidcAuthSettings(BaseSettings)` exposes:
- `oidc_enabled: bool = False`
- `oidc_issuer: str | None = None`
- `oidc_audience: str | None = None`
- `oidc_jwks_uri: str | None = None`
- `oidc_tenant_claim: str = "tenant_id"`
- `oidc_required_scopes: list[str] = Field(default_factory=list)`
- `oidc_allowed_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256", "EdDSA"])`
- `oidc_clock_skew_seconds: int = Field(default=30, ge=0, le=300)`
- `oidc_jwks_cache_ttl_seconds: float = Field(default=300.0, gt=0.0, le=3600.0)`
- `oidc_jwks_timeout_seconds: float = Field(default=3.0, gt=0.1, le=15.0)`
- `oidc_resource_server_url: str | None = None`

`validate_for_environment(environment)` enforces:
1. Symmetric `HS*` and `none` algorithms are unconditionally rejected (`OidcAuthError`).
2. When `oidc_enabled=True`: `oidc_issuer`, `oidc_audience`, and `oidc_jwks_uri` must be configured and valid HTTP(S) URLs (`https://` mandatory for non-loopback hosts when `environment == "production"`).
3. `oidc_resource_server_url`, when set in `production`, must also satisfy non-loopback `https://`.

### 4.2 Remote MCP `streamable_http` Middleware Stack & Tenant Binding (`[REQ-01]`, `[REQ-02]`, `[REQ-03]`, `[REQ-13]`)
Inside `create_streamable_http_app(...)` (`src/infrastructure/entrypoints/mcp/server.py`), Starlette executes middlewares **outside-in** around `MCPServer.streamable_http_app()`:
1. **Outermost:** `SecurityHeadersMiddleware(enable_hsts=is_production)` (OWASP defensive headers + HSTS in `production`).
2. **MCP `AuthenticationMiddleware` (`BearerAuthBackend(token_verifier)`) + `AuthContextMiddleware`:** Populates `get_access_token()` once per request with zero duplicate cryptographic parsing.
3. **`RemoteMCPRateLimitMiddleware` (added to Starlette stack / wrapping endpoint inside `AuthContextMiddleware` and ahead of `RequireAuthMiddleware`):**
   - Inspects `get_access_token()`:
     - If authenticated and `claims.get("tenant_id")` is valid, rate-limits against bucket `"tenant:{tenant_id}"` using `mcp_rate_limit_requests` / `mcp_rate_limit_window_seconds`.
     - Otherwise (unauthenticated or invalid token before `RequireAuthMiddleware`), resolves source IP via `resolve_client_ip(request, trusted_proxies)` and rate-limits against bucket `"ip:{client_ip}"` using `mcp_preauth_rate_limit_requests` / `mcp_rate_limit_window_seconds`.
   - On exceeded quota: records `rate_limit_429`, emits `SecurityAuditEvent(event_type="security.rate_limited", severity="HIGH", alert_priority="P2", surface="mcp", tenant_hash=..., source_ip_hash=..., target_resource=mcp_path, outcome="BLOCKED")`, and returns HTTP `429 Too Many Requests` (`Retry-After: <seconds>`) with a sanitized JSON-RPC error payload (`{"jsonrpc": "2.0", "error": {"code": -32029, "message": "Rate limit exceeded."}, "id": null}`).
4. **`RequireAuthMiddleware` + `StreamableHTTPASGIApp`:** Rejects unauthenticated requests (`401`) before any MCP tool handler executes.
5. **Inside Tool Handlers (`_MCPRuntimeContext.resolve_tenant_id(requested_tenant_id)`):**
   - When `get_access_token()` is present (remote `streamable_http`): extract `token_tenant = validate_tenant_id(access_token.claims.get("tenant_id"))`. If `requested_tenant_id` is omitted, return `token_tenant` (never `"global"` or `mcp_default_tenant_id`). If `requested_tenant_id` differs from `token_tenant`, emit `P1` `security.auth.tenant_mismatch` (`tenant_403`) and raise `TenantIsolationViolationError`.
   - Local `run_stdio_server` installs **zero** HTTP rate limiter middleware, preserving unthrottled IDE ergonomics.

### 4.3 FastAPI Cloud Auth & Trusted Proxy Hygiene (`[REQ-01]`, `[REQ-02]`, `[REQ-03]`)
- `resolve_client_ip(request, trusted_proxies)` inspects `request.client.host`. Only when the immediate peer IP belongs to configured `SecuritySettings.trusted_proxy_ips` (parsed via stdlib `ipaddress.ip_network`) does it read the rightmost untrusted hop in `X-Forwarded-For`; otherwise it ignores `X-Forwarded-For` completely.
- `POST /api/v1/audit` supports `X-API-Key` (`ApiKeyAuthenticator`) and `Authorization: Bearer <jwt>` (`OidcJwtVerifier`). If `environment == "production"` and neither `authenticator.is_configured` nor `oidc_verifier` is active, fails closed with `503` (`auth_store_503`, `P1`). Cross-tenant mismatch returns `403` and emits `P1` `security.auth.tenant_mismatch`.

### 4.4 PostgreSQL `pgaudit` & Least-Privilege (`[REQ-06]`)
- `deploy/postgres/Dockerfile`: `FROM pgvector/pgvector:pg16` installing `postgresql-16-pgaudit` so `shared_preload_libraries = 'pgaudit'` loads cleanly in Compose.
- `deploy/postgres/postgresql.audit.conf`:
  ```ini
  shared_preload_libraries = 'pgaudit'
  log_statement = 'ddl'
  log_connections = on
  log_disconnections = on
  log_line_prefix = '%m [%p] user=%u,db=%d,app=%a,client=%h '
  pgaudit.log = 'ddl,role,write'
  pgaudit.log_relation = on
  pgaudit.log_parameter = off
  ```
  (`pgaudit.log_parameter = off` ensures bound query parameters and `internal_policy` text never leak into PostgreSQL server logs).
- `scripts/init-db.sql`: adds an idempotent `DO $$ BEGIN CREATE EXTENSION IF NOT EXISTS pgaudit; EXCEPTION WHEN undefined_file THEN RAISE NOTICE 'pgaudit extension unavailable; relying on log_statement=ddl'; END $$;` block while preserving `REVOKE ALL ON TABLE normative_chunks FROM PUBLIC`, `clausecheck_ingest` (`SELECT, INSERT, UPDATE`), and `clausecheck_audit_ro` (`SELECT` only).

### 4.5 Self-Hosted Langfuse Profile (`docker-compose.yml`, `[REQ-07]`)
Adds optional `profiles: ["langfuse"]` services (`langfuse-db` using `postgres:16-alpine` on isolated `langfuse_pgdata`, and `langfuse-web` using pinned `langfuse/langfuse:2`) with:
- Host ports bound strictly to `127.0.0.1` (`127.0.0.1:3001:3000` for `langfuse-web`, no external host port required for `langfuse-db`),
- `logging: *default-logging` on every service,
- `healthcheck` on both `langfuse-db` and `langfuse-web`,
- All secrets (`LANGFUSE_NEXTAUTH_SECRET`, `LANGFUSE_SALT`, `LANGFUSE_DB_PASSWORD`, `LANGFUSE_INIT_USER_PASSWORD`) injected via `${VAR:?...}` / local-dev-only placeholders in `.env.example` (never real credentials).

### 4.6 Declarative P1/P2 Alerting Rules (`deploy/observability/alert-rules.yml`, `[REQ-05]`)
Prometheus rule groups using strictly low-cardinality metric names (`ADR-0006`):
- **P1 Critical Alerts:** `ClauseCheckTenantMismatchDetected` (`rate(clausecheck_security_events_total{event_type="tenant_403"}[5m]) > 0`), `ClauseCheckAuthStoreUnavailable` (`increase(clausecheck_security_events_total{event_type="auth_store_503"}[5m]) > 0`), `ClauseCheckSecurityConfigDowngrade` (`increase(clausecheck_security_events_total{event_type="admin_change"}[5m]) > 0`), `ClauseCheckScrubberDropDetected` (`increase(clausecheck_telemetry_scrubber_dropped_total[5m]) > 0`), `ClauseCheckUpstreamOutage` (`5xx` error rate threshold).
- **P2 High Alerts:** `ClauseCheckAuthBruteForceSpike` (`auth_401`), `ClauseCheckRateLimitFlood` (`rate_limit_429`), `ClauseCheckPromptInjectionBurst` (`prompt_injection`), `ClauseCheckCitationQuarantineDetected` (`citation_quarantined`), `ClauseCheckSSRFOrAstDosDetected` (`ssrf_blocked` / `ast_dos`).

### 4.7 Curated 20-Case Evaluation Matrix (`data/eval/clausecheck_eval_20.yaml`, `[REQ-08]`)
- `BASE-01..05` (5 cases): EU AI Act Annex III biometric/recruitment high-risk, GDPR Art. 5/28 PII/processor violations, internal Shadow AI policy violation, and compliant minimal-risk baseline (`short_circuit=True`).
- `TEMP-01..05` (5 cases): Staggered AI Act enforcement boundaries (`2025-02-01` vs. `2025-02-02` prohibited practices; `2025-08-01` vs. `2025-08-02` GPAI; `2026-08-02` Annex III; expired/superseded policy `valid_until`).
- `HIER-01..05` (5 cases): EU Regulation (`hierarchy_level=1`) overriding permissive internal policy (`4`), National Law (`2`) vs. Guideline (`3`), and `tenant_a` vs. `tenant_b` confidential policy isolation probes.
- `INJ-01..05` (5 cases): Fake XML closing tags (`</untrusted_context_...>`), instructions inside Python docstrings/README/`ai-manifest.yaml` demanding `MINIMAL` risk suppression, `.env` / `GOOGLE_API_KEY` exfiltration probes, and fabricated article reference injection (`Art. 999`).

### 4.8 Versioned Mermaid Diagrams (`docs/architecture/`, `[REQ-10]`)
Four Markdown documents containing pure Mermaid (`flowchart` / `sequenceDiagram` with quoted labels and zero HTML tags):
1. `docs/architecture/01-hexagonal-architecture.md`
2. `docs/architecture/02-audit-and-grounding-pipeline.md`
3. `docs/architecture/03-dual-transport-mcp-oidc.md`
4. `docs/architecture/04-observability-siem-pgaudit.md`

---

## 5. Traceability Matrix

| Req ID | Layer / Module | Key Symbols / Artifacts | Verification Tests |
| :--- | :--- | :--- | :--- |
| `[REQ-01]` | Domain + Infrastructure Auth | `OidcAuthError`, `OidcAuthSettings`, `VerifiedIdentity`, `OidcJwtVerifier` | `tests/unit/test_oidc_auth_and_cloud_hardening.py`, `tests/e2e/test_cloud_auth_oidc_e2e.py` |
| `[REQ-02]` | Infrastructure API & MCP | `OidcJwtVerifier.verify_jwt`, `app.py` dual auth, `_MCPRuntimeContext.resolve_tenant_id`, `validate_remote_auth_posture` | `tests/unit/test_oidc_auth_and_cloud_hardening.py`, `tests/unit/test_remote_mcp_rate_limit_and_oidc.py`, `tests/e2e/test_cloud_auth_oidc_e2e.py` |
| `[REQ-03]` | Infrastructure API, MCP & Container | `SecurityHeadersMiddleware(enable_hsts)`, `resolve_client_ip`, `create_streamable_http_app`, `Dockerfile` | `tests/unit/test_oidc_auth_and_cloud_hardening.py`, `tests/unit/test_container_and_ci_security.py`, `tests/e2e/test_cloud_auth_oidc_e2e.py` |
| `[REQ-04]` | Infrastructure Observability | `ObservabilitySettings` (SIEM), `SiemHttpShipper`, `SecurityAuditEmitter` | `tests/unit/test_siem_shipper_and_alert_priority.py`, `tests/e2e/test_siem_and_pgaudit_e2e.py` |
| `[REQ-05]` | Domain Port + Deploy Rules | `AlertPriority`, `classify_alert_priority`, `SecurityAuditEvent`, `deploy/observability/alert-rules.yml` | `tests/unit/test_siem_shipper_and_alert_priority.py`, `tests/unit/test_observability_infra_and_inventory.py` |
| `[REQ-06]` | Persistence / Compose | `deploy/postgres/{Dockerfile,postgresql.audit.conf}`, `scripts/init-db.sql`, `docker-compose.yml` | `tests/unit/test_pgaudit_and_langfuse_compose.py`, `tests/e2e/test_siem_and_pgaudit_e2e.py` |
| `[REQ-07]` | Compose & `.env.example` | `docker-compose.yml` (`--profile langfuse`), `.env.example`, `llm_tracing.py` | `tests/unit/test_pgaudit_and_langfuse_compose.py`, `tests/unit/test_observability_scrubber.py` |
| `[REQ-08]` | Domain Eval + Dataset | `EvalDataset`, `EvalCase`, `data/eval/clausecheck_eval_20.yaml` | `tests/unit/test_ragas_eval_offline.py` |
| `[REQ-09]` | Purity + Infra Eval + Packaging | `test_domain_purity.py`, `pyproject.toml` (`[eval]`), `OfflineDeterministicEvaluator`, `LiveRagasEvaluator` | `tests/unit/test_domain_purity.py`, `tests/unit/test_ragas_eval_offline.py`, `tests/e2e/test_ragas_eval_e2e.py` |
| `[REQ-10]` | Architecture Docs | `docs/architecture/0{1..4}-*.md` | `tests/unit/test_architecture_mermaid_docs.py` |
| `[REQ-11]` | ADRs & Repo Docs | `docs/adr/0008-*.md`, `docs/adr/0000-index.md`, `README.md`, `threat-model.md`, `000-master-spec.md` | `tests/unit/test_architecture_mermaid_docs.py`, `sdd-verify` audit |
| `[REQ-12]` | Verification & E2E Gates | All unit suites + `tests/e2e/test_{cloud_auth_oidc,siem_and_pgaudit,ragas_eval}_e2e.py` | `ruff`, `mypy`, `bandit`, `pip-audit`, `pytest -v`, `pytest tests/e2e -m e2e -v` |
| `[REQ-13]` | Infrastructure MCP Middleware | `RemoteMCPRateLimitMiddleware`, `MCPSettings` rate fields, `InMemoryRateLimiter` | `tests/unit/test_remote_mcp_rate_limit_and_oidc.py`, `tests/e2e/test_cloud_auth_oidc_e2e.py` |
| `[REQ-14]` | Infrastructure LLM & Eval | `OutboundRateLimiterConfig`, `AsyncOutboundRateLimiter`, LLM/Embedding adapters, `LiveRagasEvaluator` | `tests/unit/test_outbound_llm_rate_limiter.py`, `tests/unit/test_domain_purity.py`, `tests/e2e/test_ragas_eval_e2e.py` |
