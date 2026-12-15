"""Unit tests for Sprint 5 pure domain exceptions, artifact DTOs, ports, and sanitizer."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError

from domain.entities.artifacts import ComplianceArtifactBundle, NormativeQueryResultItem
from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import ArtifactExportError, DomainError, MCPBoundaryError
from domain.ports.compliance_artifacts import TextScrubberPort
from domain.services.artifact_sanitizer import (
    escape_markdown_and_html,
    evaluate_risk_gate,
    neutralize_github_workflow_commands,
    normalize_sarif_relative_uri,
)


class _StubScrubber:
    def scrub(self, text: str) -> str:
        return text.replace("secret", "[REDACTED]")


def test_sprint5_domain_exceptions_inherit_from_domain_error() -> None:
    """ArtifactExportError and MCPBoundaryError must inherit from DomainError."""
    assert issubclass(ArtifactExportError, DomainError)
    assert issubclass(MCPBoundaryError, DomainError)


def test_compliance_artifact_bundle_and_query_item_contracts() -> None:
    """Artifact and query DTOs enforce frozen immutability, extra='forbid', and bounds."""
    bundle = ComplianceArtifactBundle(
        repository_name="demo-repo",
        audit_date=date(2026, 8, 2),
        overall_risk_level=RiskLevel.HIGH,
        grounding_status="VERIFIED",
        needs_human_review=False,
        verified_findings_count=1,
        sarif_report={"version": "2.1.0", "runs": []},
    )
    assert bundle.verified_findings_count == 1
    with pytest.raises(ValidationError):
        bundle.repository_name = "mutated"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        ComplianceArtifactBundle(
            repository_name="demo-repo",
            audit_date=date(2026, 8, 2),
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status="VERIFIED",
            needs_human_review=False,
            verified_findings_count=-1,
        )

    item = NormativeQueryResultItem(
        chunk_id=uuid4(),
        norm_name="EU AI Act 2024/1689",
        article_ref="Art. 50(1)",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        valid_from=date(2026, 8, 2),
        excerpt="Providers shall ensure transparency.",
    )
    assert item.norm_name == "EU AI Act 2024/1689"

    with pytest.raises(ValidationError):
        NormativeQueryResultItem(
            chunk_id=uuid4(),
            norm_name="EU AI Act 2024/1689",
            article_ref="Art. 50(1)",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            valid_from=date(2026, 8, 2),
            excerpt="",
        )


def test_text_scrubber_port_runtime_protocol() -> None:
    """TextScrubberPort must be runtime_checkable with scrub(text) -> str."""
    scrubber = _StubScrubber()
    assert isinstance(scrubber, TextScrubberPort)
    assert scrubber.scrub("has secret") == "has [REDACTED]"


@pytest.mark.parametrize(
    ("raw_path", "expected"),
    [
        ("./src\\app.py", ("src/app.py", False)),
        ("src//nested/./module.py", ("src/nested/module.py", False)),
        ("../etc/passwd", ("_redacted_unsafe_path_", True)),
        ("/etc/passwd", ("_redacted_unsafe_path_", True)),
        ("C:\\Windows\\win.ini", ("_redacted_unsafe_path_", True)),
        ("file:///tmp/a.py", ("_redacted_unsafe_path_", True)),
        ("~/secret.py", ("_redacted_unsafe_path_", True)),
        ("   ", ("_redacted_unsafe_path_", True)),
        ("src/app\x00.py", ("_redacted_unsafe_path_", True)),
    ],
)
def test_normalize_sarif_relative_uri(raw_path: str, expected: tuple[str, bool]) -> None:
    """Relative POSIX paths normalize cleanly while unsafe paths are neutralized."""
    assert normalize_sarif_relative_uri(raw_path) == expected


def test_neutralize_github_workflow_commands_and_markdown_escaping() -> None:
    """Escapes HTML tags, GitHub workflow commands, and inline table breakouts."""
    raw_cmd = "::error file=app.py::Injected\n::WARNING::Warn\n::set-output name=x::1"
    defanged = neutralize_github_workflow_commands(raw_cmd)
    assert "::error" not in defanged.lower()
    assert "::warning" not in defanged.lower()
    assert "::set-output" not in defanged.lower()

    unsafe = "<script>alert(1)</script> | `code` [link](x)\n::add-mask::secret"
    escaped = escape_markdown_and_html(unsafe, inline_table=True)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "\\|" in escaped
    assert "\\`" in escaped
    assert "\\[" in escaped
    assert "::add-mask" not in escaped.lower()


def _make_minimal_report(
    *,
    risk: RiskLevel = RiskLevel.MINIMAL,
    grounding: GroundingStatus = GroundingStatus.VERIFIED,
) -> AuditReport:
    assessment = PrefilterAssessment(
        repository_root_name="demo-repo",
        scanned_python_files=1,
        requires_llm_audit=False,
        needs_human_review=False,
    )
    return AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="demo-repo",
        short_circuited=False,
        overall_risk_level=risk,
        grounding_status=grounding,
        findings=[],
        needs_human_review=False,
        prefilter_assessment=assessment,
    )


def test_evaluate_risk_gate_semantics() -> None:
    """Gate stays open for NONE, blocks >= threshold, and blocks FAILED grounding."""
    high_report = _make_minimal_report(risk=RiskLevel.HIGH, grounding=GroundingStatus.VERIFIED)
    minimal_report = _make_minimal_report(
        risk=RiskLevel.MINIMAL, grounding=GroundingStatus.VERIFIED
    )
    failed_report = _make_minimal_report(risk=RiskLevel.MINIMAL, grounding=GroundingStatus.FAILED)

    assert evaluate_risk_gate(high_report, "NONE") is False
    assert evaluate_risk_gate(failed_report, "NONE") is False
    assert evaluate_risk_gate(minimal_report, "HIGH") is False
    assert evaluate_risk_gate(high_report, "HIGH") is True
    assert evaluate_risk_gate(high_report, "LIMITED") is True
    assert evaluate_risk_gate(failed_report, "HIGH") is True
    assert evaluate_risk_gate(failed_report, "UNACCEPTABLE") is True
