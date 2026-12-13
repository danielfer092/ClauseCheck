"""Use case for zero-cost deterministic repository pre-filtering."""

from __future__ import annotations

from application.dtos.ingestion import RunPrefilterScanRequest
from domain.entities.prefilter import PrefilterAssessment
from domain.ports.repository_scanner import RepositoryScanner
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot


class RunPrefilterScanUseCase:
    """Orchestrates static repository scanning and pure deterministic risk evaluation."""

    def __init__(self, scanner: RepositoryScanner) -> None:
        self._scanner = scanner

    async def execute(self, request: RunPrefilterScanRequest) -> PrefilterAssessment:
        """Scan target repository statically and compute deterministic triage outcome."""
        snapshot = await self._scanner.scan(request.repository_path)
        return evaluate_prefilter_snapshot(
            snapshot,
            tenant_approved_providers=request.tenant_approved_providers,
        )
