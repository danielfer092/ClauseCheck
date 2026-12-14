"""Use case for executing pre-filtered, grounded compliance audits."""

from __future__ import annotations

from datetime import UTC, datetime

from application.dtos.audit import RunComplianceAuditRequest
from domain.entities.audit import AuditReport, InlineRepositoryPayload
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import AuditEngineError
from domain.ports.audit_engine import AuditEngine
from domain.ports.repository_scanner import InlineArtifactScanner, RepositoryScanner
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot

_MAX_EXCERPT_FILES = 15
_MAX_EXCERPT_CHARS_PER_FILE = 4_000


class RunComplianceAuditUseCase:
    """Orchestrates pre-filter acquisition, zero-cost short-circuiting, and AuditEngine."""

    def __init__(
        self,
        *,
        audit_engine: AuditEngine,
        local_scanner: RepositoryScanner | None = None,
        inline_scanner: InlineArtifactScanner | None = None,
    ) -> None:
        self._audit_engine = audit_engine
        self._local_scanner = local_scanner
        self._inline_scanner = inline_scanner

    async def execute(self, request: RunComplianceAuditRequest) -> AuditReport:
        """Resolve pre-filter assessment and execute the compliance audit workflow."""
        effective_date = request.audit_date or datetime.now(UTC).date()
        assessment, code_excerpts = await self._resolve_inputs(request)
        return await self._audit_engine.run_audit(
            tenant_id=request.tenant_id,
            audit_date=effective_date,
            assessment=assessment,
            code_excerpts=code_excerpts,
            force_llm_audit=request.force_llm_audit,
            surface=request.surface,
        )

    async def _resolve_inputs(
        self,
        request: RunComplianceAuditRequest,
    ) -> tuple[PrefilterAssessment, list[tuple[str, str]]]:
        if request.prefilter_assessment is not None:
            return request.prefilter_assessment, []

        if request.inline_payload is not None:
            if self._inline_scanner is None:
                raise AuditEngineError(
                    "inline_scanner is required when auditing an inline_payload."
                )
            snapshot = await self._inline_scanner.scan_inline(request.inline_payload)
            assessment = evaluate_prefilter_snapshot(
                snapshot,
                tenant_approved_providers=request.tenant_approved_providers,
            )
            return assessment, _extract_inline_excerpts(request.inline_payload)

        if request.repository_path is not None:
            if self._local_scanner is None:
                raise AuditEngineError("local_scanner is required when auditing a repository_path.")
            snapshot = await self._local_scanner.scan(request.repository_path)
            assessment = evaluate_prefilter_snapshot(
                snapshot,
                tenant_approved_providers=request.tenant_approved_providers,
            )
            return assessment, []

        raise AuditEngineError("No audit input source was provided.")


def _extract_inline_excerpts(payload: InlineRepositoryPayload) -> list[tuple[str, str]]:
    excerpts: list[tuple[str, str]] = []
    for artifact in payload.files:
        if artifact.path.lower().endswith(".py"):
            excerpts.append((artifact.path, artifact.content[:_MAX_EXCERPT_CHARS_PER_FILE]))
            if len(excerpts) >= _MAX_EXCERPT_FILES:
                break
    return excerpts
