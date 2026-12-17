"""ClauseCheck MCPServer (mcp==2.3.0) entrypoint with dual-transport security and telemetry."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.middleware import Middleware

from application.dtos.artifacts import (
    GenerateComplianceArtifactsRequest,
    QueryNormativeCorpusRequest,
)
from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.generate_compliance_artifacts import GenerateComplianceArtifactsUseCase
from application.use_cases.query_normative_corpus import QueryNormativeCorpusUseCase
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.audit import AuditReport, InlineRepositoryPayload, validate_tenant_id
from domain.entities.prefilter import PrefilterAssessment, ScanWarningCode
from domain.exceptions import (
    DomainError,
    InvalidQueryError,
    MCPBoundaryError,
    TenantIsolationViolationError,
)
from domain.ports.audit_engine import AuditEngine
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.normative_repository import NormativeRepository
from domain.ports.repository_scanner import InlineArtifactScanner, RepositoryScanner
from domain.ports.telemetry import AuditEventSeverity, SecurityAuditEvent, TelemetryPort
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.auth import OidcJwtVerifier
from infrastructure.config import (
    AuditEngineSettings,
    EmbeddingSettings,
    LLMSettings,
    MCPSettings,
    ObservabilitySettings,
    OidcAuthSettings,
    PersistenceSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.api.security import (
    InMemoryRateLimiter,
    SecurityHeadersMiddleware,
)
from infrastructure.entrypoints.mcp.schemas import (
    ArtifactBundleOutput,
    AuditSnapshotToolOutput,
    PrefilterSnapshotToolOutput,
    QueryRegulationsToolOutput,
)
from infrastructure.entrypoints.mcp.security import (
    RemoteMCPRateLimitMiddleware,
    build_remote_auth_settings,
    build_remote_transport_security,
    build_resource_security,
    enforce_stdio_stderr_isolation,
    resolve_confined_output_file,
    resolve_confined_workspace_path,
    validate_remote_auth_posture,
)
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.scrubber import (
    DefaultTextScrubber,
    pseudonymize_identifier,
    scrub_text,
)
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository
from infrastructure.scanners.python_repository_scanner import (
    InMemoryArtifactScanner,
    LocalRepositoryScanner,
)


@dataclass
class MCPServerDependencies:
    """Explicit dependency container for ClauseCheck MCPServer."""

    mcp_settings: MCPSettings | None = None
    observability_settings: ObservabilitySettings | None = None
    security_settings: SecuritySettings | None = None
    audit_engine_settings: AuditEngineSettings | None = None
    oidc_settings: OidcAuthSettings | None = None
    telemetry: TelemetryPort | None = None
    audit_engine: AuditEngine | None = None
    repository_scanner: RepositoryScanner | None = None
    inline_scanner: InlineArtifactScanner | None = None
    embedding_provider: EmbeddingProvider | None = None
    normative_repository: NormativeRepository | None = None
    db_manager: DatabaseManager | None = None


def _enforce_inline_payload_bounds(
    payload: InlineRepositoryPayload,
    settings: AuditEngineSettings,
) -> None:
    """Enforce AuditEngineSettings file-count, per-file, and total byte limits."""
    if len(payload.files) > settings.audit_max_inline_files:
        raise InvalidQueryError(
            f"Inline payload exceeds maximum file count ({settings.audit_max_inline_files})."
        )
    total_bytes = 0
    for artifact in payload.files:
        file_bytes = len(artifact.content.encode("utf-8"))
        if file_bytes > settings.audit_max_inline_file_bytes:
            raise InvalidQueryError(
                f"Inline file {artifact.path!r} exceeds per-file byte limit "
                f"({settings.audit_max_inline_file_bytes})."
            )
        total_bytes += file_bytes
        if total_bytes > settings.audit_max_inline_total_bytes:
            raise InvalidQueryError(
                f"Inline payload exceeds total byte limit "
                f"({settings.audit_max_inline_total_bytes})."
            )


class _MCPRuntimeContext:
    """Lazy-initializing runtime holder for MCP tools with clean shutdown disposal."""

    def __init__(self, deps: MCPServerDependencies) -> None:
        self.mcp_settings = deps.mcp_settings or MCPSettings()
        self.security_settings = deps.security_settings or SecuritySettings()
        self.engine_settings = deps.audit_engine_settings or AuditEngineSettings()
        raw_obs = deps.observability_settings or ObservabilitySettings()
        if self.mcp_settings.mcp_transport == "stdio":
            raw_obs = enforce_stdio_stderr_isolation(raw_obs)
        self.obs_settings = raw_obs
        self.telemetry: TelemetryPort = deps.telemetry or build_telemetry_adapter(
            self.obs_settings,
            environment=self.security_settings.environment,
        )
        self.hmac_key = (
            self.obs_settings.observability_hmac_key
            if self.obs_settings.observability_hash_tenant_id
            else None
        )
        self.allowed_root = (
            Path(self.mcp_settings.mcp_allowed_root)
            if self.mcp_settings.mcp_allowed_root
            else Path.cwd()
        )
        self.local_scanner: RepositoryScanner = deps.repository_scanner or LocalRepositoryScanner()
        self.inline_scanner: InlineArtifactScanner = deps.inline_scanner or InMemoryArtifactScanner(
            max_file_bytes=self.engine_settings.audit_max_inline_file_bytes
        )
        self._audit_engine = deps.audit_engine
        self._embedding_provider = deps.embedding_provider
        self._normative_repository = deps.normative_repository
        self._db_manager = deps.db_manager
        self._owns_db_manager = deps.db_manager is None
        self.scrubber = DefaultTextScrubber()

    def resolve_tenant_id(self, tenant_id: str | None) -> str:
        """Resolve verified OIDC tenant claim (remote) or explicit/default tenant_id (local)."""
        access_token = get_access_token()
        if access_token is not None:
            claims = access_token.claims if isinstance(access_token.claims, dict) else {}
            raw_claim = claims.get("tenant_id")
            if not isinstance(raw_claim, str) or not raw_claim.strip():
                raise TenantIsolationViolationError(
                    "Authenticated bearer token is missing a valid tenant_id claim."
                )
            bound_tenant = validate_tenant_id(raw_claim)
            if tenant_id is not None and tenant_id.strip():
                requested = validate_tenant_id(tenant_id)
                if requested != bound_tenant:
                    self.emit_security_denial(
                        event_type="security.auth.tenant_mismatch",
                        target_resource="mcp_tool",
                        tenant_id=bound_tenant,
                        severity="HIGH",
                        metric_event="tenant_403",
                    )
                    raise TenantIsolationViolationError(
                        "Authenticated bearer token is not authorized for the requested tenant_id."
                    )
            return bound_tenant

        candidate = self.mcp_settings.mcp_default_tenant_id if tenant_id is None else tenant_id
        return validate_tenant_id(candidate)

    def _get_repository(self) -> NormativeRepository:
        if self._normative_repository is None:
            if self._db_manager is None:
                self._db_manager = DatabaseManager(PersistenceSettings().database_url)
            self._normative_repository = PostgresNormativeRepository(
                self._db_manager.session_factory
            )
        return self._normative_repository

    def _get_embedder(self) -> EmbeddingProvider:
        if self._embedding_provider is None:
            self._embedding_provider = create_embedding_provider(EmbeddingSettings())
        return self._embedding_provider

    def _get_audit_engine(self) -> AuditEngine:
        if self._audit_engine is None:
            engine_settings = self.engine_settings
            self._audit_engine = LangGraphAuditEngine(
                embedding_provider=self._get_embedder(),
                normative_repository=self._get_repository(),
                auditor_llm=create_auditor_llm(LLMSettings()),
                max_queries=engine_settings.audit_max_queries,
                hybrid_search_limit=engine_settings.audit_hybrid_search_limit,
                max_retrieved_chunks=engine_settings.audit_max_retrieved_chunks,
                max_cross_ref_hops=engine_settings.audit_max_cross_ref_hops,
                max_citation_retries=engine_settings.audit_max_citation_retries,
                max_untrusted_chars=engine_settings.audit_max_untrusted_chars,
                max_code_chars=engine_settings.audit_max_code_chars,
                telemetry=self.telemetry,
            )
        return self._audit_engine

    def emit_security_denial(
        self,
        *,
        event_type: str,
        target_resource: str,
        tenant_id: str | None = None,
        severity: AuditEventSeverity = "HIGH",
        metric_event: str | None = None,
    ) -> None:
        tenant_hash = pseudonymize_identifier(tenant_id, hmac_key=self.hmac_key, fallback="global")
        if metric_event == "allowlist_422":
            self.telemetry.record_security_event(event_type="allowlist_422")
        elif metric_event == "tenant_403":
            self.telemetry.record_security_event(event_type="tenant_403")
        self.telemetry.emit_security_audit(
            SecurityAuditEvent(
                event_type=event_type,
                severity=severity,
                surface="mcp",
                tenant_hash=tenant_hash,
                target_resource=target_resource,
                outcome="DENIED",
                metadata={"transport": self.mcp_settings.mcp_transport},
            )
        )

    def resolve_repo_path_for_transport(
        self,
        raw_path: str,
        *,
        tool_name: str,
        tenant_id: str | None = None,
    ) -> str:
        if self.mcp_settings.mcp_transport != "stdio":
            self.emit_security_denial(
                event_type="security.mcp.remote_path_forbidden",
                target_resource=tool_name,
                tenant_id=tenant_id,
            )
            raise MCPBoundaryError(
                "Filesystem repository_path scanning is forbidden on remote MCP transport."
            )
        try:
            resolved = resolve_confined_workspace_path(raw_path, self.allowed_root)
            return str(resolved)
        except MCPBoundaryError:
            self.emit_security_denial(
                event_type="security.mcp.path_denied",
                target_resource=tool_name,
                tenant_id=tenant_id,
            )
            raise

    async def shutdown(self) -> None:
        self.telemetry.flush()
        self.telemetry.shutdown()
        if self._db_manager is not None and self._owns_db_manager:
            await self._db_manager.dispose()


def _parse_iso_date(value: str | None) -> date | None:
    if value is None or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise InvalidQueryError(
            "audit_date/as_of_date must be a valid ISO YYYY-MM-DD date."
        ) from exc


def create_mcp_server(
    deps: MCPServerDependencies | None = None,
    *,
    token_verifier: TokenVerifier | None = None,
    auth_settings: AuthSettings | None = None,
) -> MCPServer[Any]:
    """Build a configured MCPServer (mcp==2.3.0) with 4 snapshot tools and day-1 telemetry."""
    runtime = _MCPRuntimeContext(deps or MCPServerDependencies())

    @asynccontextmanager
    async def _lifespan(_server: MCPServer[Any]) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await runtime.shutdown()

    server = MCPServer(
        name="ClauseCheck",
        title="ClauseCheck Compliance-as-Code Copilot",
        instructions=(
            "Deterministic EU AI Act, GDPR, AEPD, and internal policy compliance copilot. "
            "All citations are fail-closed grounded against retrieved normative chunks."
        ),
        version="0.1.0",
        token_verifier=token_verifier,
        auth=auth_settings,
        resource_security=build_resource_security(),
        lifespan=_lifespan,
    )

    @server.tool(
        name="audit_repository_snapshot",
        description=(
            "Run a grounded compliance audit over a local repository path (stdio only), "
            "inline_payload, or prefilter_assessment, optionally returning SARIF v2.1.0, "
            "Model Card, and EU AI Act Art. 50 Transparency Notice in one snapshot call."
        ),
        structured_output=True,
    )
    async def audit_repository_snapshot(
        tenant_id: str | None = None,
        repository_path: str | None = None,
        inline_payload: dict[str, Any] | None = None,
        prefilter_assessment: dict[str, Any] | None = None,
        audit_date: str | None = None,
        approved_providers: list[str] | None = None,
        force_llm_audit: bool = False,
        include_sarif: bool = False,
        include_model_card: bool = False,
        include_transparency_notice: bool = False,
    ) -> AuditSnapshotToolOutput:
        with runtime.telemetry.start_span(
            "clausecheck.mcp.tool",
            attributes={
                "mcp.tool_name": "audit_repository_snapshot",
                "mcp.transport": runtime.mcp_settings.mcp_transport,
                "outcome": "started",
            },
        ) as span:
            try:
                resolved_tenant_id = runtime.resolve_tenant_id(tenant_id)
                parsed_date = _parse_iso_date(audit_date)
                confined_repo: str | None = None
                if repository_path is not None:
                    confined_repo = runtime.resolve_repo_path_for_transport(
                        repository_path,
                        tool_name="audit_repository_snapshot",
                        tenant_id=resolved_tenant_id,
                    )

                parsed_inline = (
                    InlineRepositoryPayload.model_validate(inline_payload)
                    if inline_payload is not None
                    else None
                )
                if parsed_inline is not None:
                    _enforce_inline_payload_bounds(parsed_inline, runtime.engine_settings)
                parsed_prefilter = (
                    PrefilterAssessment.model_validate(prefilter_assessment)
                    if prefilter_assessment is not None
                    else None
                )

                use_case = RunComplianceAuditUseCase(
                    audit_engine=runtime._get_audit_engine(),
                    local_scanner=runtime.local_scanner,
                    inline_scanner=runtime.inline_scanner,
                )
                report = await use_case.execute(
                    RunComplianceAuditRequest(
                        tenant_id=resolved_tenant_id,
                        audit_date=parsed_date,
                        tenant_approved_providers=approved_providers,
                        prefilter_assessment=parsed_prefilter,
                        inline_payload=parsed_inline,
                        repository_path=confined_repo,
                        force_llm_audit=force_llm_audit,
                        surface="mcp",
                    )
                )

                ast_warnings = [
                    w
                    for w in report.prefilter_assessment.warnings
                    if w.code == ScanWarningCode.SYNTAX_ERROR
                ]
                if ast_warnings:
                    tenant_hash = pseudonymize_identifier(
                        resolved_tenant_id, hmac_key=runtime.hmac_key, fallback="global"
                    )
                    runtime.telemetry.record_security_event(
                        event_type="ast_dos",
                        amount=len(ast_warnings),
                    )
                    runtime.telemetry.emit_security_audit(
                        SecurityAuditEvent(
                            event_type="security.app.ast_dos",
                            severity="MEDIUM",
                            surface="mcp",
                            tenant_hash=tenant_hash,
                            target_resource="audit_repository_snapshot",
                            outcome="BLOCKED",
                            metadata={"warning_count": len(ast_warnings)},
                        )
                    )

                artifacts_out: ArtifactBundleOutput | None = None
                if include_sarif or include_model_card or include_transparency_notice:
                    bundle = GenerateComplianceArtifactsUseCase(
                        text_scrubber=runtime.scrubber
                    ).execute(
                        GenerateComplianceArtifactsRequest(
                            audit_report=report,
                            include_sarif=include_sarif,
                            include_model_card=include_model_card,
                            include_transparency_notice=include_transparency_notice,
                            include_pr_summary=False,
                        )
                    )
                    artifacts_out = ArtifactBundleOutput(
                        repository_name=bundle.repository_name,
                        audit_date=bundle.audit_date.isoformat(),
                        overall_risk_level=bundle.overall_risk_level.value,
                        grounding_status=bundle.grounding_status.value,
                        needs_human_review=bundle.needs_human_review,
                        verified_findings_count=bundle.verified_findings_count,
                        sarif_report=bundle.sarif_report,
                        model_card_markdown=bundle.model_card_markdown,
                        transparency_notice_markdown=bundle.transparency_notice_markdown,
                        pr_summary_markdown=bundle.pr_summary_markdown,
                    )

                span.set_attribute("outcome", "success")
                return AuditSnapshotToolOutput(
                    tenant_id=report.tenant_id,
                    audit_date=report.audit_date.isoformat(),
                    repository_name=report.repository_name,
                    short_circuited=report.short_circuited,
                    overall_risk_level=report.overall_risk_level.value,
                    grounding_status=report.grounding_status.value,
                    needs_human_review=report.needs_human_review,
                    verified_findings_count=len(report.findings),
                    rejected_findings_count=report.rejected_findings_count,
                    audit_report=report.model_dump(mode="json"),
                    artifacts=artifacts_out,
                )
            except (TenantIsolationViolationError, InvalidQueryError, ValidationError) as exc:
                span.set_attribute("outcome", "denied")
                runtime.emit_security_denial(
                    event_type="security.mcp.validation_failed",
                    target_resource="audit_repository_snapshot",
                    tenant_id=tenant_id if isinstance(tenant_id, str) else None,
                    severity="MEDIUM",
                    metric_event="allowlist_422",
                )
                raise ToolError(scrub_text(str(exc))) from exc
            except MCPBoundaryError as exc:
                span.set_attribute("outcome", "denied")
                raise ToolError(scrub_text(str(exc))) from exc
            except DomainError as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError(scrub_text(str(exc))) from exc
            except Exception as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError("Compliance audit failed due to an internal error.") from exc

    @server.tool(
        name="prefilter_repository_snapshot",
        description=(
            "Run zero-cost (€0) deterministic AST/manifest static pre-filtering with zero "
            "database or LLM calls over a local workspace repository_path or inline_payload."
        ),
        structured_output=True,
    )
    async def prefilter_repository_snapshot(
        repository_path: str | None = None,
        inline_payload: dict[str, Any] | None = None,
        approved_providers: list[str] | None = None,
    ) -> PrefilterSnapshotToolOutput:
        with runtime.telemetry.start_span(
            "clausecheck.mcp.tool",
            attributes={
                "mcp.tool_name": "prefilter_repository_snapshot",
                "mcp.transport": runtime.mcp_settings.mcp_transport,
                "outcome": "started",
            },
        ) as span:
            try:
                if (repository_path is None) == (inline_payload is None):
                    raise InvalidQueryError(
                        "Exactly one of repository_path or inline_payload must be provided."
                    )

                if repository_path is not None:
                    confined_repo = runtime.resolve_repo_path_for_transport(
                        repository_path,
                        tool_name="prefilter_repository_snapshot",
                    )
                    snapshot = await runtime.local_scanner.scan(confined_repo)
                else:
                    parsed_inline = InlineRepositoryPayload.model_validate(inline_payload)
                    _enforce_inline_payload_bounds(parsed_inline, runtime.engine_settings)
                    snapshot = await runtime.inline_scanner.scan_inline(parsed_inline)

                assessment = evaluate_prefilter_snapshot(
                    snapshot,
                    tenant_approved_providers=approved_providers,
                )
                span.set_attribute("outcome", "success")
                return PrefilterSnapshotToolOutput(
                    repository_root_name=assessment.repository_root_name,
                    scanned_python_files=assessment.scanned_python_files,
                    requires_llm_audit=assessment.requires_llm_audit,
                    needs_human_review=assessment.needs_human_review,
                    escalation_reasons=list(assessment.escalation_reasons),
                    candidate_regulatory_tags=list(assessment.candidate_regulatory_tags),
                    signal_count=len(assessment.signals),
                    warning_count=len(assessment.warnings),
                    prefilter_assessment=assessment.model_dump(mode="json"),
                )
            except (InvalidQueryError, ValidationError) as exc:
                span.set_attribute("outcome", "denied")
                runtime.emit_security_denial(
                    event_type="security.mcp.validation_failed",
                    target_resource="prefilter_repository_snapshot",
                    severity="MEDIUM",
                    metric_event="allowlist_422",
                )
                raise ToolError(scrub_text(str(exc))) from exc
            except MCPBoundaryError as exc:
                span.set_attribute("outcome", "denied")
                raise ToolError(scrub_text(str(exc))) from exc
            except DomainError as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError(scrub_text(str(exc))) from exc
            except Exception as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError("Pre-filter snapshot failed due to an internal error.") from exc

    @server.tool(
        name="query_regulations",
        description=(
            "Read-only temporal hybrid search over active EU AI Act, GDPR, AEPD, and "
            "tenant-scoped internal policy clauses."
        ),
        structured_output=True,
    )
    async def query_regulations(
        query: str,
        tenant_id: str | None = None,
        as_of_date: str | None = None,
        limit: int = 5,
    ) -> QueryRegulationsToolOutput:
        with runtime.telemetry.start_span(
            "clausecheck.mcp.tool",
            attributes={
                "mcp.tool_name": "query_regulations",
                "mcp.transport": runtime.mcp_settings.mcp_transport,
                "outcome": "started",
            },
        ) as span:
            try:
                resolved_tenant_id = runtime.resolve_tenant_id(tenant_id)
                if not isinstance(query, str) or not query.strip():
                    raise InvalidQueryError("query must be a non-empty string.")
                cleaned_query = query.strip()
                max_query_chars = runtime.mcp_settings.mcp_max_query_chars
                if len(cleaned_query) > max_query_chars:
                    raise InvalidQueryError(
                        f"query exceeds maximum length of {max_query_chars} characters."
                    )
                parsed_date = _parse_iso_date(as_of_date)
                req = QueryNormativeCorpusRequest(
                    tenant_id=resolved_tenant_id,
                    query=cleaned_query,
                    as_of_date=parsed_date,
                    limit=limit,
                )
                use_case = QueryNormativeCorpusUseCase(
                    embedding_provider=runtime._get_embedder(),
                    normative_repository=runtime._get_repository(),
                    text_scrubber=runtime.scrubber,
                )
                resp = await use_case.execute(req)
                span.set_attribute("outcome", "success")
                return QueryRegulationsToolOutput(
                    tenant_id=resp.tenant_id,
                    as_of_date=resp.as_of_date.isoformat(),
                    total_returned=resp.total_returned,
                    items=[item.model_dump(mode="json") for item in resp.items],
                )
            except (TenantIsolationViolationError, InvalidQueryError, ValidationError) as exc:
                span.set_attribute("outcome", "denied")
                runtime.emit_security_denial(
                    event_type="security.mcp.validation_failed",
                    target_resource="query_regulations",
                    tenant_id=tenant_id if isinstance(tenant_id, str) else None,
                    severity="MEDIUM",
                    metric_event="allowlist_422",
                )
                raise ToolError(scrub_text(str(exc))) from exc
            except DomainError as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError(scrub_text(str(exc))) from exc
            except Exception as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError("Regulatory query failed due to an internal error.") from exc

    @server.tool(
        name="generate_compliance_artifacts",
        description=(
            "Statelessly generate OASIS SARIF v2.1.0, Model Card, EU AI Act Art. 50 "
            "Transparency Notice, and PR Summary Markdown from a verified AuditReport."
        ),
        structured_output=True,
    )
    async def generate_compliance_artifacts(
        audit_report: dict[str, Any],
        include_sarif: bool = True,
        include_model_card: bool = False,
        include_transparency_notice: bool = False,
        include_pr_summary: bool = False,
        output_dir: str | None = None,
    ) -> ArtifactBundleOutput:
        with runtime.telemetry.start_span(
            "clausecheck.mcp.tool",
            attributes={
                "mcp.tool_name": "generate_compliance_artifacts",
                "mcp.transport": runtime.mcp_settings.mcp_transport,
                "outcome": "started",
            },
        ) as span:
            try:
                parsed_report = AuditReport.model_validate(audit_report)
                confined_dir: Path | None = None
                if output_dir is not None:
                    if runtime.mcp_settings.mcp_transport != "stdio":
                        runtime.emit_security_denial(
                            event_type="security.mcp.remote_path_forbidden",
                            target_resource="generate_compliance_artifacts",
                            tenant_id=parsed_report.tenant_id,
                        )
                        raise MCPBoundaryError(
                            "Disk output_dir writes are forbidden on remote MCP transport."
                        )
                    if not runtime.mcp_settings.mcp_allow_local_artifact_writes:
                        runtime.emit_security_denial(
                            event_type="security.mcp.path_denied",
                            target_resource="generate_compliance_artifacts",
                            tenant_id=parsed_report.tenant_id,
                        )
                        raise MCPBoundaryError(
                            "Local artifact disk writes are disabled "
                            "(set MCP_ALLOW_LOCAL_ARTIFACT_WRITES=true to opt in)."
                        )
                    try:
                        confined_dir = resolve_confined_output_file(
                            output_dir,
                            runtime.allowed_root,
                        )
                        if confined_dir.exists() and not confined_dir.is_dir():
                            raise MCPBoundaryError(
                                "Output directory path exists and is not a directory."
                            )
                    except MCPBoundaryError:
                        runtime.emit_security_denial(
                            event_type="security.mcp.path_denied",
                            target_resource="generate_compliance_artifacts",
                            tenant_id=parsed_report.tenant_id,
                        )
                        raise

                bundle = GenerateComplianceArtifactsUseCase(text_scrubber=runtime.scrubber).execute(
                    GenerateComplianceArtifactsRequest(
                        audit_report=parsed_report,
                        include_sarif=include_sarif,
                        include_model_card=include_model_card,
                        include_transparency_notice=include_transparency_notice,
                        include_pr_summary=include_pr_summary,
                    )
                )

                written_files: list[str] = []
                if confined_dir is not None:
                    confined_dir.mkdir(parents=True, exist_ok=True)
                    if bundle.sarif_report is not None:
                        sarif_file = resolve_confined_output_file(
                            str(confined_dir / "clausecheck-results.sarif"),
                            runtime.allowed_root,
                        )
                        sarif_file.write_text(
                            json.dumps(bundle.sarif_report, indent=2),
                            encoding="utf-8",
                        )
                        written_files.append("clausecheck-results.sarif")
                    if bundle.model_card_markdown is not None:
                        mc_file = resolve_confined_output_file(
                            str(confined_dir / "clausecheck-model-card.md"),
                            runtime.allowed_root,
                        )
                        mc_file.write_text(bundle.model_card_markdown, encoding="utf-8")
                        written_files.append("clausecheck-model-card.md")
                    if bundle.transparency_notice_markdown is not None:
                        tn_file = resolve_confined_output_file(
                            str(confined_dir / "clausecheck-art50-notice.md"),
                            runtime.allowed_root,
                        )
                        tn_file.write_text(
                            bundle.transparency_notice_markdown,
                            encoding="utf-8",
                        )
                        written_files.append("clausecheck-art50-notice.md")
                    if bundle.pr_summary_markdown is not None:
                        pr_file = resolve_confined_output_file(
                            str(confined_dir / "clausecheck-pr-summary.md"),
                            runtime.allowed_root,
                        )
                        pr_file.write_text(bundle.pr_summary_markdown, encoding="utf-8")
                        written_files.append("clausecheck-pr-summary.md")

                span.set_attribute("outcome", "success")
                return ArtifactBundleOutput(
                    repository_name=bundle.repository_name,
                    audit_date=bundle.audit_date.isoformat(),
                    overall_risk_level=bundle.overall_risk_level.value,
                    grounding_status=bundle.grounding_status.value,
                    needs_human_review=bundle.needs_human_review,
                    verified_findings_count=bundle.verified_findings_count,
                    sarif_report=bundle.sarif_report,
                    model_card_markdown=bundle.model_card_markdown,
                    transparency_notice_markdown=bundle.transparency_notice_markdown,
                    pr_summary_markdown=bundle.pr_summary_markdown,
                    written_files=written_files,
                )
            except MCPBoundaryError as exc:
                span.set_attribute("outcome", "denied")
                raise ToolError(scrub_text(str(exc))) from exc
            except (DomainError, ValidationError) as exc:
                span.set_attribute("outcome", "denied")
                runtime.emit_security_denial(
                    event_type="security.mcp.validation_failed",
                    target_resource="generate_compliance_artifacts",
                    severity="MEDIUM",
                    metric_event="allowlist_422",
                )
                raise ToolError(scrub_text(str(exc))) from exc
            except Exception as exc:
                span.set_attribute("outcome", "error")
                runtime.telemetry.capture_exception(exc)
                raise ToolError("Compliance artifact generation failed.") from exc

    return server


def create_streamable_http_app(
    deps: MCPServerDependencies | None = None,
    *,
    token_verifier: TokenVerifier | None = None,
    auth_settings: AuthSettings | None = None,
    oidc_settings: OidcAuthSettings | None = None,
) -> Starlette:
    """Build hardened Starlette Streamable HTTP app with fail-closed auth and rate limiting."""
    resolved_deps = deps or MCPServerDependencies()
    mcp_settings = (resolved_deps.mcp_settings or MCPSettings()).model_copy(
        update={"mcp_transport": "streamable_http"}
    )
    security_settings = resolved_deps.security_settings or SecuritySettings()
    active_oidc = oidc_settings or resolved_deps.oidc_settings or OidcAuthSettings()
    active_oidc.validate_for_environment(security_settings.environment)

    effective_verifier = token_verifier
    if (
        effective_verifier is None
        and active_oidc.oidc_enabled
        and active_oidc.oidc_issuer
        and active_oidc.oidc_audience
        and active_oidc.oidc_jwks_uri
    ):
        effective_verifier = OidcJwtVerifier(
            issuer=active_oidc.oidc_issuer,
            audience=active_oidc.oidc_audience,
            jwks_uri=active_oidc.oidc_jwks_uri,
            tenant_claim=active_oidc.oidc_tenant_claim,
            allowed_algorithms=active_oidc.oidc_allowed_algorithms,
            required_scopes=active_oidc.oidc_required_scopes,
            clock_skew_seconds=active_oidc.oidc_clock_skew_seconds,
            jwks_cache_ttl_seconds=active_oidc.oidc_jwks_cache_ttl_seconds,
            jwks_timeout_seconds=active_oidc.oidc_jwks_timeout_seconds,
            resource_server_url=active_oidc.oidc_resource_server_url,
        )

    validate_remote_auth_posture(mcp_settings, security_settings, effective_verifier)

    effective_auth = auth_settings
    if effective_verifier is not None and effective_auth is None:
        effective_auth = build_remote_auth_settings(mcp_settings, active_oidc)

    obs_settings = resolved_deps.observability_settings or ObservabilitySettings()
    telemetry = resolved_deps.telemetry or build_telemetry_adapter(
        obs_settings,
        environment=security_settings.environment,
    )
    hmac_key = (
        obs_settings.observability_hmac_key if obs_settings.observability_hash_tenant_id else None
    )

    remote_deps = MCPServerDependencies(
        mcp_settings=mcp_settings,
        observability_settings=obs_settings,
        security_settings=security_settings,
        audit_engine_settings=resolved_deps.audit_engine_settings,
        oidc_settings=active_oidc,
        telemetry=telemetry,
        audit_engine=resolved_deps.audit_engine,
        repository_scanner=resolved_deps.repository_scanner,
        inline_scanner=resolved_deps.inline_scanner,
        embedding_provider=resolved_deps.embedding_provider,
        normative_repository=resolved_deps.normative_repository,
        db_manager=resolved_deps.db_manager,
    )
    server = create_mcp_server(
        remote_deps,
        token_verifier=effective_verifier,
        auth_settings=effective_auth,
    )
    app = server.streamable_http_app(
        streamable_http_path=mcp_settings.mcp_streamable_http_path,
        stateless_http=True,
        max_request_body_size=mcp_settings.mcp_max_request_body_bytes,
        transport_security=build_remote_transport_security(mcp_settings),
        host=mcp_settings.mcp_host,
    )

    tenant_limiter = InMemoryRateLimiter(
        max_requests=mcp_settings.mcp_rate_limit_requests,
        window_seconds=mcp_settings.mcp_rate_limit_window_seconds,
    )
    preauth_limiter = InMemoryRateLimiter(
        max_requests=mcp_settings.mcp_preauth_rate_limit_requests,
        window_seconds=mcp_settings.mcp_rate_limit_window_seconds,
    )
    is_production = security_settings.environment == "production"
    app.user_middleware.insert(
        0,
        Middleware(
            SecurityHeadersMiddleware,
            enable_hsts=is_production and security_settings.enable_hsts,
        ),
    )
    app.user_middleware.append(
        Middleware(
            RemoteMCPRateLimitMiddleware,
            mcp_path=mcp_settings.mcp_streamable_http_path,
            tenant_limiter=tenant_limiter,
            preauth_limiter=preauth_limiter,
            telemetry=telemetry,
            trusted_proxies=tuple(security_settings.trusted_proxy_ips),
            hmac_key=hmac_key,
        )
    )
    app.middleware_stack = app.build_middleware_stack()
    return app


async def run_stdio_server(deps: MCPServerDependencies | None = None) -> None:
    """Run ClauseCheck MCPServer over stdio with strict stderr-only log/audit isolation."""
    resolved_deps = deps or MCPServerDependencies()
    mcp_settings = (resolved_deps.mcp_settings or MCPSettings()).model_copy(
        update={"mcp_transport": "stdio"}
    )
    obs_settings = enforce_stdio_stderr_isolation(
        resolved_deps.observability_settings or ObservabilitySettings()
    )
    stdio_deps = MCPServerDependencies(
        mcp_settings=mcp_settings,
        observability_settings=obs_settings,
        security_settings=resolved_deps.security_settings,
        audit_engine_settings=resolved_deps.audit_engine_settings,
        telemetry=resolved_deps.telemetry,
        audit_engine=resolved_deps.audit_engine,
        repository_scanner=resolved_deps.repository_scanner,
        inline_scanner=resolved_deps.inline_scanner,
        embedding_provider=resolved_deps.embedding_provider,
        normative_repository=resolved_deps.normative_repository,
        db_manager=resolved_deps.db_manager,
    )
    server = create_mcp_server(stdio_deps)
    await server.run_stdio_async()


def main() -> int:
    """Synchronous CLI entrypoint for python -m infrastructure.entrypoints.mcp.server."""
    asyncio.run(run_stdio_server())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
