"""Unit tests for RunComplianceAuditRequest DTO and RunComplianceAuditUseCase."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, date, datetime
from uuid import uuid4

import pytest

from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.audit import (
    AuditReport,
    GroundingStatus,
    InlineFileArtifact,
    InlineRepositoryPayload,
)
from domain.entities.audit_finding import RiskLevel
from domain.entities.prefilter import (
    ExtractedImport,
    PrefilterAssessment,
    RepositoryScanSnapshot,
)
from domain.exceptions import AuditEngineError, TenantIsolationViolationError
from domain.ports.telemetry import TelemetrySurface


class _FakeLocalScanner:
    def __init__(self, snapshot: RepositoryScanSnapshot) -> None:
        self._snapshot = snapshot
        self.calls: list[str] = []

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        self.calls.append(repository_path)
        return self._snapshot


class _FakeInlineScanner:
    def __init__(self, snapshot: RepositoryScanSnapshot) -> None:
        self._snapshot = snapshot
        self.calls: list[InlineRepositoryPayload] = []

    async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
        self.calls.append(payload)
        return self._snapshot


class _SpyAuditEngine:
    def __init__(self) -> None:
        self.invocations: list[dict[str, object]] = []

    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
        surface: TelemetrySurface = "api",
    ) -> AuditReport:
        self.invocations.append(
            {
                "tenant_id": tenant_id,
                "audit_date": audit_date,
                "assessment": assessment,
                "code_excerpts": list(code_excerpts),
                "force_llm_audit": force_llm_audit,
                "surface": surface,
            }
        )
        return AuditReport(
            tenant_id=tenant_id,
            audit_date=audit_date,
            repository_name=assessment.repository_root_name,
            short_circuited=not assessment.requires_llm_audit and not force_llm_audit,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=(
                GroundingStatus.SHORT_CIRCUITED
                if not assessment.requires_llm_audit and not force_llm_audit
                else GroundingStatus.VERIFIED
            ),
            needs_human_review=assessment.needs_human_review,
            escalation_reasons=list(assessment.escalation_reasons),
            prefilter_assessment=assessment,
        )


def _assessment(*, requires_llm_audit: bool = False) -> PrefilterAssessment:
    return PrefilterAssessment(
        repository_root_name="demo-repo",
        scanned_python_files=1,
        requires_llm_audit=requires_llm_audit,
        needs_human_review=False,
    )


@pytest.mark.parametrize("bad_tenant", ["", "   ", "../admin", "acme corp", "tenant;DROP"])
def test_request_rejects_invalid_tenant_id_allowlist(bad_tenant: str) -> None:
    """Zero-trust allowlist validation rejects malformed tenant_id."""
    with pytest.raises(TenantIsolationViolationError):
        RunComplianceAuditRequest(
            tenant_id=bad_tenant,
            prefilter_assessment=_assessment(),
        )


def test_request_requires_exactly_one_input_source() -> None:
    """Request rejects zero sources or multiple simultaneous sources."""
    with pytest.raises(AuditEngineError):
        RunComplianceAuditRequest(tenant_id="acme_corp")

    with pytest.raises(AuditEngineError):
        RunComplianceAuditRequest(
            tenant_id="acme_corp",
            prefilter_assessment=_assessment(),
            repository_path="/repo",
        )


async def test_use_case_defaults_audit_date_and_runs_direct_assessment() -> None:
    """Use case defaults audit_date to UTC today and forwards assessment to engine."""
    engine = _SpyAuditEngine()
    use_case = RunComplianceAuditUseCase(audit_engine=engine)

    report = await use_case.execute(
        RunComplianceAuditRequest(
            tenant_id="  acme_corp  ",
            prefilter_assessment=_assessment(requires_llm_audit=False),
        )
    )

    assert report.tenant_id == "acme_corp"
    assert report.audit_date == datetime.now(UTC).date()
    assert report.short_circuited is True
    assert len(engine.invocations) == 1
    assert engine.invocations[0]["surface"] == "api"


async def test_use_case_forwards_explicit_surface_to_audit_engine() -> None:
    """RunComplianceAuditRequest validates surface and RunComplianceAuditUseCase forwards it."""
    engine = _SpyAuditEngine()
    use_case = RunComplianceAuditUseCase(audit_engine=engine)
    req = RunComplianceAuditRequest(
        tenant_id="acme_corp",
        prefilter_assessment=_assessment(requires_llm_audit=False),
        surface="cli",
    )
    await use_case.execute(req)
    assert engine.invocations[0]["surface"] == "cli"


async def test_use_case_scans_inline_payload_and_passes_python_code_excerpts() -> None:
    """Inline payload triggers InlineArtifactScanner, evaluator, and Python code excerpts."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="inline-ai",
        scanned_python_files=1,
        imports=[
            ExtractedImport(
                source_file="app.py",
                line_number=1,
                module_name="openai",
            )
        ],
    )
    inline_scanner = _FakeInlineScanner(snapshot)
    engine = _SpyAuditEngine()
    use_case = RunComplianceAuditUseCase(
        audit_engine=engine,
        inline_scanner=inline_scanner,
    )
    payload = InlineRepositoryPayload(
        repository_name="inline-ai",
        files=[
            InlineFileArtifact(path="app.py", content="import openai\n"),
            InlineFileArtifact(path="README.md", content="Internal tool"),
        ],
    )

    report = await use_case.execute(
        RunComplianceAuditRequest(
            tenant_id="tenant_a",
            audit_date=date(2026, 8, 2),
            tenant_approved_providers=["gemini"],
            inline_payload=payload,
        )
    )

    assert len(inline_scanner.calls) == 1
    assert report.short_circuited is False
    excerpts = engine.invocations[0]["code_excerpts"]
    assert excerpts == [("app.py", "import openai\n")]


async def test_use_case_scans_local_repository_and_fails_when_scanner_missing() -> None:
    """Repository path triggers local scanner; missing scanner raises AuditEngineError."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name=f"repo-{uuid4().hex[:6]}",
        scanned_python_files=1,
    )
    local_scanner = _FakeLocalScanner(snapshot)
    engine = _SpyAuditEngine()

    use_case = RunComplianceAuditUseCase(
        audit_engine=engine,
        local_scanner=local_scanner,
    )
    report = await use_case.execute(
        RunComplianceAuditRequest(
            tenant_id="tenant_a",
            audit_date=date(2026, 8, 2),
            repository_path="./sample-repo",
        )
    )
    assert local_scanner.calls == ["./sample-repo"]
    assert report.short_circuited is True

    bare_use_case = RunComplianceAuditUseCase(audit_engine=engine)
    with pytest.raises(AuditEngineError):
        await bare_use_case.execute(
            RunComplianceAuditRequest(
                tenant_id="tenant_a",
                inline_payload=InlineRepositoryPayload(
                    files=[InlineFileArtifact(path="app.py", content="x = 1")]
                ),
            )
        )
    with pytest.raises(AuditEngineError):
        await bare_use_case.execute(
            RunComplianceAuditRequest(
                tenant_id="tenant_a",
                repository_path="./sample-repo",
            )
        )
