"""Unit tests for Sprint 3 domain port protocols and async signatures."""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from datetime import date
from typing import Protocol, get_type_hints

from domain.entities.audit import (
    AuditLLMOutput,
    AuditReport,
    GroundingStatus,
    GuardrailedPromptPayload,
    InlineRepositoryPayload,
)
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import NormativeChunk
from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    RepositoryScanSnapshot,
)
from domain.ports.audit_engine import AuditEngine
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from domain.ports.repository_scanner import InlineArtifactScanner


class _InlineScannerStub:
    async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
        return RepositoryScanSnapshot(
            repository_root_name=payload.repository_name,
            scanned_python_files=len(payload.files),
        )


class _AuditorLLMStub:
    async def audit_compliance(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        signals: Sequence[PrefilterSignal],
        candidate_regulatory_tags: Sequence[str],
        retrieved_chunks: Sequence[NormativeChunk],
        guardrailed_payload: GuardrailedPromptPayload,
        correction_feedback: Sequence[str] = (),
    ) -> AuditLLMOutput:
        return AuditLLMOutput()


class _AuditEngineStub:
    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
        surface: str = "api",
    ) -> AuditReport:
        _ = surface
        return AuditReport(
            tenant_id=tenant_id,
            audit_date=audit_date,
            repository_name=assessment.repository_root_name,
            short_circuited=True,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=GroundingStatus.SHORT_CIRCUITED,
            needs_human_review=assessment.needs_human_review,
            prefilter_assessment=assessment,
        )


def test_sprint3_ports_are_runtime_checkable_protocols() -> None:
    """Verify InlineArtifactScanner, ComplianceAuditorLLM, and AuditEngine Protocols."""
    for proto, stub in (
        (InlineArtifactScanner, _InlineScannerStub()),
        (ComplianceAuditorLLM, _AuditorLLMStub()),
        (AuditEngine, _AuditEngineStub()),
    ):
        assert issubclass(proto, Protocol)  # type: ignore[arg-type]
        assert isinstance(stub, proto)


def test_sprint3_ports_declare_expected_async_signatures() -> None:
    """Verify async signatures and return type hints on Sprint 3 ports."""
    expected = {
        (InlineArtifactScanner, "scan_inline"): ["self", "payload"],
        (ComplianceAuditorLLM, "audit_compliance"): [
            "self",
            "tenant_id",
            "audit_date",
            "signals",
            "candidate_regulatory_tags",
            "retrieved_chunks",
            "guardrailed_payload",
            "correction_feedback",
        ],
        (AuditEngine, "run_audit"): [
            "self",
            "tenant_id",
            "audit_date",
            "assessment",
            "code_excerpts",
            "force_llm_audit",
            "surface",
        ],
    }

    for (proto, method_name), params in expected.items():
        method = getattr(proto, method_name)
        assert inspect.iscoroutinefunction(method)
        sig = inspect.signature(method)
        assert list(sig.parameters.keys()) == params
        hints = get_type_hints(method)
        assert "return" in hints
