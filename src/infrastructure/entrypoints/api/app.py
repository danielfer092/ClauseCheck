"""FastAPI application factory for ClauseCheck compliance auditing."""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.audit import AuditReport, InlineRepositoryPayload
from domain.exceptions import (
    AuditEngineError,
    DomainError,
    EmbeddingDimensionError,
    EmbeddingProviderError,
    InvalidAuditFindingError,
    InvalidQueryError,
    LLMProviderError,
    OidcAuthError,
    PromptGuardrailError,
    RepositoryScanError,
    TemporalValidityError,
    TenantIsolationViolationError,
)
from domain.ports.audit_engine import AuditEngine
from domain.ports.repository_scanner import InlineArtifactScanner
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.auth import OidcJwtVerifier
from infrastructure.config import (
    AuditEngineSettings,
    EmbeddingSettings,
    LLMSettings,
    ObservabilitySettings,
    OidcAuthSettings,
    PersistenceSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.api.schemas import (
    AuditHttpRequest,
    ErrorResponse,
    HealthResponse,
)
from infrastructure.entrypoints.api.security import (
    ApiKeyAuthenticator,
    InMemoryRateLimiter,
    SecurityHeadersMiddleware,
    resolve_client_ip,
)
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.scrubber import pseudonymize_identifier
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner


def _enforce_inline_payload_bounds(
    payload: InlineRepositoryPayload | None,
    settings: AuditEngineSettings,
) -> None:
    if payload is None:
        return
    if len(payload.files) > settings.audit_max_inline_files:
        raise HTTPException(
            status_code=413,
            detail=(
                f"Inline payload exceeds maximum file count ({settings.audit_max_inline_files})."
            ),
        )
    total_bytes = 0
    for artifact in payload.files:
        file_bytes = len(artifact.content.encode("utf-8"))
        if file_bytes > settings.audit_max_inline_file_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Inline file {artifact.path!r} exceeds per-file byte limit "
                    f"({settings.audit_max_inline_file_bytes})."
                ),
            )
        total_bytes += file_bytes
        if total_bytes > settings.audit_max_inline_total_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Inline payload exceeds total byte limit "
                    f"({settings.audit_max_inline_total_bytes})."
                ),
            )


def create_app(
    *,
    audit_engine: AuditEngine | None = None,
    inline_scanner: InlineArtifactScanner | None = None,
    engine_settings: AuditEngineSettings | None = None,
    security_settings: SecuritySettings | None = None,
    observability_settings: ObservabilitySettings | None = None,
    rate_limiter: InMemoryRateLimiter | None = None,
    metrics: SecurityMetricsRegistry | None = None,
    telemetry: TelemetryPort | None = None,
    oidc_settings: OidcAuthSettings | None = None,
    oidc_verifier: OidcJwtVerifier | None = None,
) -> FastAPI:
    """Create a hardened FastAPI instance for ClauseCheck compliance audits."""
    active_engine_settings = engine_settings or AuditEngineSettings()
    active_security_settings = security_settings or SecuritySettings()
    active_obs_settings = observability_settings or ObservabilitySettings()
    active_metrics = metrics or SecurityMetricsRegistry()
    active_telemetry = telemetry or build_telemetry_adapter(
        active_obs_settings,
        environment=active_security_settings.environment,
        metrics=active_metrics,
    )
    hmac_key = (
        active_obs_settings.observability_hmac_key
        if active_obs_settings.observability_hash_tenant_id
        else None
    )
    is_production = active_security_settings.environment == "production"
    active_oidc_verifier = oidc_verifier
    if active_oidc_verifier is None:
        active_oidc_settings = oidc_settings or OidcAuthSettings()
        active_oidc_settings.validate_for_environment(active_security_settings.environment)
        if (
            active_oidc_settings.oidc_enabled
            and active_oidc_settings.oidc_issuer
            and active_oidc_settings.oidc_audience
            and active_oidc_settings.oidc_jwks_uri
        ):
            active_oidc_verifier = OidcJwtVerifier(
                issuer=active_oidc_settings.oidc_issuer,
                audience=active_oidc_settings.oidc_audience,
                jwks_uri=active_oidc_settings.oidc_jwks_uri,
                tenant_claim=active_oidc_settings.oidc_tenant_claim,
                allowed_algorithms=active_oidc_settings.oidc_allowed_algorithms,
                required_scopes=active_oidc_settings.oidc_required_scopes,
                clock_skew_seconds=active_oidc_settings.oidc_clock_skew_seconds,
                jwks_cache_ttl_seconds=active_oidc_settings.oidc_jwks_cache_ttl_seconds,
                jwks_timeout_seconds=active_oidc_settings.oidc_jwks_timeout_seconds,
                resource_server_url=active_oidc_settings.oidc_resource_server_url,
            )
    authenticator = ApiKeyAuthenticator(
        api_keys_json=active_security_settings.api_keys_json,
        environment=active_security_settings.environment,
        allow_dev_unauthenticated=active_security_settings.allow_dev_unauthenticated,
    )
    active_rate_limiter = rate_limiter or InMemoryRateLimiter(
        max_requests=active_security_settings.rate_limit_requests,
        window_seconds=active_security_settings.rate_limit_window_seconds,
    )

    active_telemetry.emit_security_audit(
        SecurityAuditEvent(
            event_type="admin.auth.keys_loaded",
            severity="LOW",
            surface="config",
            target_resource="AUDIT_API_KEYS_JSON",
            outcome="SUCCESS",
            metadata={
                "key_count": authenticator.key_count,
                "keystore_digest": authenticator.keystore_digest,
            },
        )
    )
    if (
        not is_production
        or active_security_settings.allow_dev_unauthenticated
        or (is_production and not active_obs_settings.observability_hash_tenant_id)
    ):
        active_telemetry.record_security_event(event_type="admin_change")
        active_telemetry.emit_security_audit(
            SecurityAuditEvent(
                event_type="admin.security.config_downgrade",
                severity="CRITICAL" if is_production else "HIGH",
                surface="config",
                target_resource="SecuritySettings",
                outcome="SUCCESS",
                metadata={
                    "environment": active_security_settings.environment,
                    "allow_dev_unauthenticated": active_security_settings.allow_dev_unauthenticated,
                    "hash_tenant_id": active_obs_settings.observability_hash_tenant_id,
                },
            )
        )

    db_manager_holder: list[DatabaseManager] = []

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            active_telemetry.flush()
            active_telemetry.shutdown()
            for manager in db_manager_holder:
                await manager.dispose()

    app = FastAPI(
        title="ClauseCheck Compliance Audit API",
        version="0.1.0",
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
        lifespan=_lifespan,
    )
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

    def _resolve_use_case() -> RunComplianceAuditUseCase:
        nonlocal audit_engine
        if audit_engine is None:
            persistence_cfg = PersistenceSettings()
            embedding_cfg = EmbeddingSettings()
            llm_cfg = LLMSettings()
            db_manager = DatabaseManager(
                persistence_cfg.database_url,
                environment=active_security_settings.environment,
            )
            db_manager_holder.append(db_manager)
            audit_engine = LangGraphAuditEngine(
                embedding_provider=create_embedding_provider(embedding_cfg),
                normative_repository=PostgresNormativeRepository(db_manager.session_factory),
                auditor_llm=create_auditor_llm(llm_cfg),
                max_queries=active_engine_settings.audit_max_queries,
                hybrid_search_limit=active_engine_settings.audit_hybrid_search_limit,
                max_retrieved_chunks=active_engine_settings.audit_max_retrieved_chunks,
                max_cross_ref_hops=active_engine_settings.audit_max_cross_ref_hops,
                max_citation_retries=active_engine_settings.audit_max_citation_retries,
                max_untrusted_chars=active_engine_settings.audit_max_untrusted_chars,
                max_code_chars=active_engine_settings.audit_max_code_chars,
                metrics=active_metrics,
                telemetry=active_telemetry,
            )
        scanner = inline_scanner or InMemoryArtifactScanner(
            max_file_bytes=active_engine_settings.audit_max_inline_file_bytes
        )
        return RunComplianceAuditUseCase(audit_engine=audit_engine, inline_scanner=scanner)

    @app.exception_handler(TenantIsolationViolationError)
    async def _handle_tenant_error(
        _request: Request,
        exc: TenantIsolationViolationError,
    ) -> JSONResponse:
        active_telemetry.record_security_event(event_type="allowlist_422")
        active_telemetry.record_http_error(status_code=422, error_code="TENANT_VALIDATION_ERROR")
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error_code="TENANT_VALIDATION_ERROR",
                detail=str(exc),
            ).model_dump(),
        )

    @app.exception_handler(InvalidQueryError)
    async def _handle_query_error(_request: Request, exc: InvalidQueryError) -> JSONResponse:
        active_telemetry.record_security_event(event_type="allowlist_422")
        active_telemetry.record_http_error(status_code=422, error_code="INVALID_AUDIT_REQUEST")
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error_code="INVALID_AUDIT_REQUEST",
                detail=str(exc),
            ).model_dump(),
        )

    @app.exception_handler(TemporalValidityError)
    @app.exception_handler(RepositoryScanError)
    @app.exception_handler(AuditEngineError)
    @app.exception_handler(PromptGuardrailError)
    @app.exception_handler(InvalidAuditFindingError)
    async def _handle_domain_validation_error(
        _request: Request,
        exc: DomainError,
    ) -> JSONResponse:
        active_telemetry.record_http_error(status_code=422, error_code="DOMAIN_VALIDATION_ERROR")
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error_code="DOMAIN_VALIDATION_ERROR",
                detail=str(exc),
            ).model_dump(),
        )

    @app.exception_handler(LLMProviderError)
    @app.exception_handler(EmbeddingProviderError)
    @app.exception_handler(EmbeddingDimensionError)
    async def _handle_upstream_provider_error(
        _request: Request,
        exc: DomainError,
    ) -> JSONResponse:
        active_telemetry.record_http_error(status_code=502, error_code="UPSTREAM_PROVIDER_ERROR")
        active_telemetry.capture_exception(exc)
        return JSONResponse(
            status_code=502,
            content=ErrorResponse(
                error_code="UPSTREAM_PROVIDER_ERROR",
                detail="Upstream AI provider failed to complete the audit request.",
            ).model_dump(),
        )

    @app.exception_handler(SQLAlchemyError)
    async def _handle_db_error(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
        active_telemetry.record_http_error(status_code=503, error_code="PERSISTENCE_UNAVAILABLE")
        active_telemetry.capture_exception(exc)
        return JSONResponse(
            status_code=503,
            content=ErrorResponse(
                error_code="PERSISTENCE_UNAVAILABLE",
                detail="Normative database is temporarily unavailable.",
            ).model_dump(),
        )

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        """Return deterministic service liveness without exposing configuration or secrets."""
        return HealthResponse()

    if active_obs_settings.observability_metrics_enabled:

        @app.get("/metrics")
        async def prometheus_metrics(
            authorization: str | None = Header(default=None, alias="Authorization"),
        ) -> Response:
            """Return low-cardinality Prometheus exposition metrics behind bearer auth in prod."""
            expected_secret = active_obs_settings.observability_metrics_token
            if is_production:
                provided = ""
                if authorization and authorization.lower().startswith("bearer "):
                    provided = authorization[7:].strip()
                expected = (
                    expected_secret.get_secret_value().strip()
                    if expected_secret is not None
                    else ""
                )
                if not expected or not hmac.compare_digest(provided, expected):
                    active_telemetry.record_security_event(event_type="auth_401")
                    raise HTTPException(
                        status_code=401,
                        detail="Unauthorized metrics access.",
                        headers={"WWW-Authenticate": "Bearer"},
                    )
            render_fn = getattr(active_telemetry, "render_prometheus_metrics", None)
            body = render_fn() if callable(render_fn) else ""
            return Response(
                content=str(body),
                media_type="text/plain; version=0.0.4; charset=utf-8",
            )

    @app.post("/api/v1/audit", response_model=AuditReport)
    async def run_audit(
        request: Request,
        payload: AuditHttpRequest,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> AuditReport:
        """Execute a compliance audit from a structured assessment or bounded inline files."""
        client_ip = resolve_client_ip(request, active_security_settings.trusted_proxy_ips)
        ip_hash = pseudonymize_identifier(client_ip, hmac_key=hmac_key, fallback="local")
        target_tenant_hash = pseudonymize_identifier(
            payload.tenant_id, hmac_key=hmac_key, fallback="global"
        )
        actor_hash = target_tenant_hash
        auth_configured = authenticator.is_configured or active_oidc_verifier is not None

        if not auth_configured:
            if not authenticator.allows_unauthenticated_dev:
                active_telemetry.record_security_event(event_type="auth_store_503")
                active_telemetry.record_http_error(
                    status_code=503, error_code="AUTH_STORE_UNCONFIGURED"
                )
                active_telemetry.emit_security_audit(
                    SecurityAuditEvent(
                        event_type="admin.auth.store_503",
                        severity="CRITICAL",
                        surface="api",
                        actor_hash="system",
                        tenant_hash=target_tenant_hash,
                        source_ip_hash=ip_hash,
                        target_resource="/api/v1/audit",
                        outcome="FAILED",
                    )
                )
                raise HTTPException(
                    status_code=503,
                    detail="API authentication store is not configured.",
                )
        else:
            bound_tenant: str | None = None
            has_bearer = bool(authorization and authorization.lower().startswith("bearer "))
            if has_bearer and active_oidc_verifier is not None:
                bearer_token = (authorization or "")[7:].strip()
                try:
                    identity = await active_oidc_verifier.verify_jwt(bearer_token)
                except OidcAuthError as exc:
                    active_telemetry.record_security_event(event_type="auth_401")
                    active_telemetry.record_http_error(
                        status_code=401, error_code="AUTH_INVALID_JWT"
                    )
                    active_telemetry.emit_security_audit(
                        SecurityAuditEvent(
                            event_type="security.auth.jwt_invalid",
                            severity="HIGH",
                            surface="api",
                            actor_hash="anonymous",
                            tenant_hash=target_tenant_hash,
                            source_ip_hash=ip_hash,
                            target_resource="/api/v1/audit",
                            outcome="DENIED",
                        )
                    )
                    raise HTTPException(
                        status_code=401,
                        detail="Invalid or expired bearer token.",
                        headers={"WWW-Authenticate": "Bearer"},
                    ) from exc
                bound_tenant = identity.tenant_id
            elif authenticator.is_configured and not has_bearer:
                bound_tenant = authenticator.authenticate(x_api_key)
                if bound_tenant is None:
                    active_telemetry.record_security_event(event_type="auth_401")
                    active_telemetry.record_http_error(
                        status_code=401, error_code="AUTH_INVALID_KEY"
                    )
                    active_telemetry.emit_security_audit(
                        SecurityAuditEvent(
                            event_type="security.auth.failed",
                            severity="HIGH",
                            surface="api",
                            actor_hash="anonymous",
                            tenant_hash=target_tenant_hash,
                            source_ip_hash=ip_hash,
                            target_resource="/api/v1/audit",
                            outcome="DENIED",
                        )
                    )
                    raise HTTPException(
                        status_code=401,
                        detail="Missing or invalid X-API-Key.",
                    )
            else:
                active_telemetry.record_security_event(event_type="auth_401")
                active_telemetry.record_http_error(status_code=401, error_code="AUTH_INVALID_KEY")
                active_telemetry.emit_security_audit(
                    SecurityAuditEvent(
                        event_type="security.auth.failed",
                        severity="HIGH",
                        surface="api",
                        actor_hash="anonymous",
                        tenant_hash=target_tenant_hash,
                        source_ip_hash=ip_hash,
                        target_resource="/api/v1/audit",
                        outcome="DENIED",
                    )
                )
                raise HTTPException(
                    status_code=401,
                    detail="Missing or invalid authentication credentials.",
                )

            actor_hash = pseudonymize_identifier(bound_tenant, hmac_key=hmac_key, fallback="global")
            if bound_tenant != payload.tenant_id:
                active_telemetry.record_security_event(event_type="tenant_403")
                active_telemetry.record_http_error(status_code=403, error_code="TENANT_MISMATCH")
                active_telemetry.emit_security_audit(
                    SecurityAuditEvent(
                        event_type="security.auth.tenant_mismatch",
                        severity="HIGH",
                        surface="api",
                        actor_hash=actor_hash,
                        tenant_hash=target_tenant_hash,
                        source_ip_hash=ip_hash,
                        target_resource="/api/v1/audit",
                        outcome="DENIED",
                    )
                )
                raise HTTPException(
                    status_code=403,
                    detail="Authenticated credentials are not authorized for the target tenant.",
                )

        for bucket_key in (f"ip:{client_ip}", f"tenant:{payload.tenant_id}"):
            allowed, retry_after = active_rate_limiter.check_and_record(bucket_key)
            if not allowed:
                active_telemetry.record_security_event(event_type="rate_limit_429")
                active_telemetry.record_http_error(status_code=429, error_code="RATE_LIMITED")
                active_telemetry.emit_security_audit(
                    SecurityAuditEvent(
                        event_type="security.rate_limited",
                        severity="MEDIUM",
                        surface="api",
                        actor_hash=actor_hash,
                        tenant_hash=target_tenant_hash,
                        source_ip_hash=ip_hash,
                        target_resource="/api/v1/audit",
                        outcome="BLOCKED",
                        metadata={"retry_after": retry_after},
                    )
                )
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded. Retry later.",
                    headers={"Retry-After": str(retry_after)},
                )

        _enforce_inline_payload_bounds(payload.inline_payload, active_engine_settings)
        use_case = _resolve_use_case()
        return await use_case.execute(
            RunComplianceAuditRequest(
                tenant_id=payload.tenant_id,
                audit_date=payload.audit_date,
                tenant_approved_providers=payload.tenant_approved_providers,
                prefilter_assessment=payload.prefilter_assessment,
                inline_payload=payload.inline_payload,
                force_llm_audit=payload.force_llm_audit,
                surface="api",
            )
        )

    return app
