"""Unit tests for RunPrefilterScanUseCase."""

from __future__ import annotations

from application.dtos.ingestion import RunPrefilterScanRequest
from application.use_cases.run_prefilter_scan import RunPrefilterScanUseCase
from domain.entities.prefilter import (
    AiManifestIntent,
    ExtractedImport,
    PrefilterAssessment,
    RepositoryScanSnapshot,
    SignalCategory,
)


class _SpyRepositoryScanner:
    def __init__(self, snapshot: RepositoryScanSnapshot) -> None:
        self._snapshot = snapshot
        self.scanned_paths: list[str] = []

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        self.scanned_paths.append(repository_path)
        return self._snapshot


async def test_run_prefilter_scan_forwards_tenant_allowlist_and_serializes_json() -> None:
    """Invoke scanner, forward tenant_approved_providers, and return PrefilterAssessment."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="demo-ai",
        scanned_python_files=1,
        imports=[
            ExtractedImport(source_file="app.py", line_number=1, module_name="openai"),
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Automated document classification and response drafting.",
            approved_providers=["openai", "gemini"],
        ),
    )
    scanner = _SpyRepositoryScanner(snapshot)
    use_case = RunPrefilterScanUseCase(scanner=scanner)

    assessment = await use_case.execute(
        RunPrefilterScanRequest(
            repository_path="/tmp/demo-ai",
            tenant_approved_providers=["gemini"],
        )
    )

    assert scanner.scanned_paths == ["/tmp/demo-ai"]
    assert isinstance(assessment, PrefilterAssessment)
    assert assessment.requires_llm_audit is True
    assert any(s.category == SignalCategory.SHADOW_AI for s in assessment.signals)
    assert PrefilterAssessment.model_validate_json(assessment.model_dump_json()) == assessment
