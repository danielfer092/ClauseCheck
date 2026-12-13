"""Unit tests for Sprint 3 domain exceptions, tenant allowlist, and audit entities."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError

from domain.entities.audit import (
    TENANT_ID_PATTERN,
    AuditLLMOutput,
    AuditReport,
    CandidateFinding,
    CitationVerificationOutcome,
    GroundingStatus,
    GuardrailedPromptPayload,
    InlineFileArtifact,
    InlineRepositoryPayload,
    RetrievedChunkProvenance,
    validate_tenant_id,
)
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import (
    AuditEngineError,
    DomainError,
    InvalidQueryError,
    LLMProviderError,
    PromptGuardrailError,
    TenantIsolationViolationError,
    UnverifiedCitationError,
)


def _sample_assessment() -> PrefilterAssessment:
    return PrefilterAssessment(
        repository_root_name="sample-repo",
        scanned_python_files=1,
        requires_llm_audit=True,
        needs_human_review=False,
    )


def test_sprint3_domain_exceptions_inherit_from_domain_error() -> None:
    """Verify new Sprint 3 exceptions inherit cleanly from DomainError."""
    assert issubclass(LLMProviderError, DomainError)
    assert issubclass(AuditEngineError, DomainError)
    assert issubclass(PromptGuardrailError, DomainError)


@pytest.mark.parametrize(
    ("raw_tenant", "expected"),
    [
        ("global", "global"),
        ("acme_corp", "acme_corp"),
        ("acme-corp-01", "acme-corp-01"),
        ("  tenant_a  ", "tenant_a"),
        ("A" * 64, "A" * 64),
    ],
)
def test_validate_tenant_id_accepts_valid_allowlist_values(
    raw_tenant: str,
    expected: str,
) -> None:
    """Valid trimmed identifiers matching ^[a-zA-Z0-9_-]{1,64}$ are accepted."""
    assert TENANT_ID_PATTERN.pattern == r"^[a-zA-Z0-9_-]{1,64}$"
    assert validate_tenant_id(raw_tenant) == expected


@pytest.mark.parametrize(
    "bad_tenant",
    [
        "",
        "   ",
        "../admin",
        "acme corp",
        "tenant;DROP",
        "tenant/sub",
        "a" * 65,
        123,
        None,
    ],
)
def test_validate_tenant_id_rejects_invalid_values(bad_tenant: object) -> None:
    """Invalid, blank, or non-string tenant_id raises TenantIsolationViolationError."""
    with pytest.raises(TenantIsolationViolationError):
        validate_tenant_id(bad_tenant)


@pytest.mark.parametrize(
    ("raw_path", "expected"),
    [
        ("src/app.py", "src/app.py"),
        ("  ./pkg/main.py  ", "pkg/main.py"),
        ("pkg\\sub\\mod.py", "pkg/sub/mod.py"),
        (".env.example", ".env.example"),
        ("config/.env.template", "config/.env.template"),
        (".env.sample", ".env.sample"),
    ],
)
def test_inline_file_artifact_normalizes_valid_relative_posix_paths(
    raw_path: str,
    expected: str,
) -> None:
    """InlineFileArtifact normalizes relative POSIX paths and allows env templates."""
    artifact = InlineFileArtifact(path=raw_path, content="print('ok')")
    assert artifact.path == expected


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "/etc/passwd",
        "\\windows\\system32",
        "C:/repo/app.py",
        "C:\\repo\\app.py",
        "../secret.py",
        "src/../../etc/passwd",
        "src/app\x00.py",
        ".env",
        "config/.env",
        ".env.local",
        ".env.production",
        "deploy/.env.staging",
        123,
    ],
)
def test_inline_file_artifact_rejects_traversal_absolute_and_real_env_paths(
    bad_path: object,
) -> None:
    """Reject traversal, absolute paths, NUL bytes, and real .env files."""
    with pytest.raises((InvalidQueryError, ValidationError)):
        InlineFileArtifact(path=bad_path, content="SECRET=1")  # type: ignore[arg-type]


def test_inline_repository_payload_requires_non_empty_files_and_forbids_extra() -> None:
    """InlineRepositoryPayload requires >= 1 file and extra='forbid'."""
    with pytest.raises(ValidationError):
        InlineRepositoryPayload(files=[])

    with pytest.raises(ValidationError):
        InlineRepositoryPayload(
            files=[InlineFileArtifact(path="app.py", content="x = 1")],
            repository_path="/tmp/unsafe",  # type: ignore[call-arg]
        )


def test_candidate_and_llm_output_models_are_immutable() -> None:
    """Verify CandidateFinding, AuditLLMOutput, and guardrail models are frozen."""
    candidate = CandidateFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=4,
        evidence="import face_recognition",
        violated_clause_ref="Art. 6(2)",
        chunk_id=uuid4(),
        version_date=date(2026, 8, 2),
        explanation="Biometric system requires high-risk controls.",
    )
    output = AuditLLMOutput(findings=[candidate], analysis_summary="One finding.")
    guardrail = GuardrailedPromptPayload(
        nonce="0123456789abcdef0123456789abcdef",
        wrapped_untrusted_context="<untrusted_context_0123>ok</untrusted_context_0123>",
        wrapped_scanned_code="<scanned_code_0123>pass</scanned_code_0123>",
    )
    provenance = RetrievedChunkProvenance(
        chunk_id=candidate.chunk_id,
        norm_name="EU AI Act",
        article_ref="Art. 6(2)",
        valid_from=date(2026, 8, 2),
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        source_type=SourceType.PUBLIC_LAW,
    )
    outcome = CitationVerificationOutcome()

    assert len(output.findings) == 1
    assert guardrail.neutralized_breakout_count == 0
    assert provenance.via_cross_reference is False
    assert outcome.rejected_count == 0

    with pytest.raises(ValidationError):
        candidate.explanation = "mutated"  # type: ignore[misc]


def test_audit_report_enforces_fail_closed_citations_and_tenant_allowlist() -> None:
    """AuditReport must reject any unverified finding and invalid tenant_id."""
    unverified = AuditFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=1,
        evidence="import openai",
        violated_clause_ref="POL-AI-001",
        chunk_id=uuid4(),
        version_date=date(2026, 1, 1),
        explanation="Unverified candidate.",
        citation_verified=False,
    )
    with pytest.raises(UnverifiedCitationError):
        AuditReport(
            tenant_id="acme_corp",
            audit_date=date(2026, 8, 2),
            repository_name="sample-repo",
            short_circuited=False,
            overall_risk_level=RiskLevel.HIGH,
            grounding_status=GroundingStatus.FAILED,
            findings=[unverified],
            needs_human_review=True,
            prefilter_assessment=_sample_assessment(),
        )

    verified = unverified.model_copy(update={"citation_verified": True})
    with pytest.raises(TenantIsolationViolationError):
        AuditReport(
            tenant_id="../bad",
            audit_date=date(2026, 8, 2),
            repository_name="sample-repo",
            short_circuited=False,
            overall_risk_level=RiskLevel.HIGH,
            grounding_status=GroundingStatus.VERIFIED,
            findings=[verified],
            needs_human_review=False,
            prefilter_assessment=_sample_assessment(),
        )

    report = AuditReport(
        tenant_id="  acme_corp  ",
        audit_date=date(2026, 8, 2),
        repository_name="sample-repo",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.VERIFIED,
        findings=[verified],
        needs_human_review=False,
        prefilter_assessment=_sample_assessment(),
    )
    assert report.tenant_id == "acme_corp"
