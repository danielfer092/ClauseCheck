"""FastAPI application factory for ClauseCheck compliance auditing."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request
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
    PromptGuardrailError,
    RepositoryScanError,
    TemporalValidityError,
    TenantIsolationViolationError,
)
from domain.ports.audit_engine import AuditEngine
from domain.ports.repository_scanner import InlineArtifactScanner
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.config import (
    AuditEngineSettings,
    EmbeddingSettings,
    LLMSettings,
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
)
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.observability.metrics import SecurityMetricsRegistry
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
    rate_limiter: InMemoryRateLimiter | None = None,
    metrics: SecurityMetricsRegistry | None = None,
) -> FastAPI:
    """Create a hardened FastAPI instance for ClauseCheck compliance audits."""
    active_engine_settings = engine_settings or AuditEngineSettings()
    active_security_settings = security_settings or SecuritySettings()
    active_metrics = metrics or SecurityMetricsRegistry()
    is_production = active_security_settings.environment == "production"
    authenticator = ApiKeyAuthenticator(
        api_keys_json=active_security_settings.api_keys_json,
        environment=active_security_settings.environment,
        allow_dev_unauthenticated=active_security_settings.allow_dev_unauthenticated,
    )
    active_rate_limiter = rate_limiter or InMemoryRateLimiter(
        max_requests=active_security_settings.rate_limit_requests,
        window_seconds=active_security_settings.rate_limit_window_seconds,
    )

    db_manager_holder: list[DatabaseManager] = []

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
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
    app.add_middleware(SecurityHeadersMiddleware)

    def _resolve_use_case() -> RunComplianceAuditUseCase:
        nonlocal audit_engine
        if audit_engine is None:
            persistence_cfg = PersistenceSettings()
            embedding_cfg = EmbeddingSettings()
            llm_cfg = LLMSettings()
            db_manager = DatabaseManager(persistence_cfg.database_url)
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
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error_code="TENANT_VALIDATION_ERROR",
                detail=str(exc),
            ).model_dump(),
        )

    @app.exception_handler(InvalidQueryError)
    async def _handle_query_error(_request: Request, exc: InvalidQueryError) -> JSONResponse:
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
        _exc: DomainError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content=ErrorResponse(
                error_code="UPSTREAM_PROVIDER_ERROR",
                detail="Upstream AI provider failed to complete the audit request.",
            ).model_dump(),
        )

    @app.exception_handler(SQLAlchemyError)
    async def _handle_db_error(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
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

    @app.post("/api/v1/audit", response_model=AuditReport)
    async def run_audit(
        request: Request,
        payload: AuditHttpRequest,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> AuditReport:
        """Execute a compliance audit from a structured assessment or bounded inline files."""
        if not authenticator.is_configured:
            if not authenticator.allows_unauthenticated_dev:
                active_metrics.increment("auth_failures_total")
                raise HTTPException(
                    status_code=503,
                    detail="API authentication store is not configured.",
                )
        else:
            bound_tenant = authenticator.authenticate(x_api_key)
            if bound_tenant is None:
                active_metrics.increment("auth_failures_total")
                raise HTTPException(
                    status_code=401,
                    detail="Missing or invalid X-API-Key.",
                )
            if bound_tenant != payload.tenant_id:
                active_metrics.increment("auth_failures_total")
                raise HTTPException(
                    status_code=403,
                    detail="Authenticated API key is not authorized for the target tenant.",
                )

        client_ip = request.client.host if request.client is not None else "unknown"
        for bucket_key in (f"ip:{client_ip}", f"tenant:{payload.tenant_id}"):
            allowed, retry_after = active_rate_limiter.check_and_record(bucket_key)
            if not allowed:
                active_metrics.increment("rate_limited_total")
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
            )
        )

    return app
