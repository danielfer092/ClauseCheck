"""Unit tests for pure Model Card, EU AI Act Art. 50 Notice, and PR Summary generators."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest

from domain.entities.audit import (
    AuditReport,
    GroundingStatus,
    RetrievedChunkProvenance,
)
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    SignalCategory,
    SignalSource,
)
from domain.exceptions import UnverifiedCitationError
from domain.services.transparency_generator import (
    PR_COMMENT_MARKER,
    generate_art50_transparency_notice_markdown,
    generate_model_card_markdown,
    generate_pr_summary_markdown,
)


class _FakeScrubber:
    def scrub(self, text: str) -> str:
        return text.replace("AIza" + ("0" * 16), "[REDACTED]")


def _make_rich_report(*, needs_human_review: bool = True) -> AuditReport:
    chunk_id = uuid4()
    fake_secret = "AIza" + ("0" * 16)
    signal = PrefilterSignal(
        category=SignalCategory.SHADOW_AI,
        source=SignalSource.PYTHON_AST,
        source_file="src/bot.py",
        line_number=3,
        evidence=f"import openai # {fake_secret}",
        provider_name="openai",
        regulatory_tags=["eu_ai_act_transparency"],
    )
    assessment = PrefilterAssessment(
        repository_root_name="ai-assistant <script>alert(1)</script>",
        scanned_python_files=4,
        signals=[signal],
        requires_llm_audit=True,
        needs_human_review=needs_human_review,
        escalation_reasons=["Shadow AI provider detected ::error::fake_cmd"],
        candidate_regulatory_tags=["eu_ai_act_transparency"],
    )
    finding = AuditFinding(
        risk_level=RiskLevel.LIMITED,
        source_file="./src\\bot.py",
        line_number=3,
        evidence=f"Chatbot lacks disclosure | `bad` {fake_secret}",
        violated_clause_ref="EU AI Act Art. 50(1)",
        chunk_id=chunk_id,
        version_date=date(2026, 8, 2),
        explanation="Interactive AI system requires Art. 50 disclosure <script>xss</script>.",
        required_artifact="Art. 50 Transparency Notice",
        needs_human_review=needs_human_review,
        citation_verified=True,
    )
    provenance = RetrievedChunkProvenance(
        chunk_id=chunk_id,
        norm_name="EU AI Act 2024/1689",
        article_ref="Art. 50(1)",
        valid_from=date(2026, 8, 2),
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        source_type=SourceType.PUBLIC_LAW,
    )
    return AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="ai-assistant <script>alert(1)</script>",
        short_circuited=False,
        overall_risk_level=RiskLevel.LIMITED,
        grounding_status=GroundingStatus.PARTIAL
        if needs_human_review
        else GroundingStatus.VERIFIED,
        findings=[finding],
        needs_human_review=needs_human_review,
        escalation_reasons=["Shadow AI provider detected ::error::fake_cmd"],
        rejected_findings_count=0,
        retrieved_chunks_count=1,
        retrieved_provenance=[provenance],
        prefilter_assessment=assessment,
    )


def test_transparency_generators_ground_citations_preserve_escalation_and_escape() -> None:
    """Model Card, Art. 50 Notice, and PR Summary escape HTML/GHA commands and scrub secrets."""
    report = _make_rich_report(needs_human_review=True)
    scrubber = _FakeScrubber()
    fake_secret = "AIza" + ("0" * 16)
    chunk_str = str(report.findings[0].chunk_id)

    model_card = generate_model_card_markdown(report, text_scrubber=scrubber)
    art50 = generate_art50_transparency_notice_markdown(report, text_scrubber=scrubber)
    pr_summary = generate_pr_summary_markdown(report, text_scrubber=scrubber)

    assert pr_summary.splitlines()[0] == PR_COMMENT_MARKER
    assert PR_COMMENT_MARKER == "<!-- clausecheck-compliance-summary -->"

    for rendered in (model_card, art50, pr_summary):
        assert fake_secret not in rendered
        assert "<script>" not in rendered
        assert "&lt;script&gt;" in rendered
        assert "::error" not in rendered.lower()
        assert "HUMAN REVIEW REQUIRED" in rendered.upper()
        assert "EU AI Act Art. 50(1)" in rendered
        assert chunk_str in rendered

    assert "System Overview" in model_card
    assert "Normative Provenance Ledger" in model_card
    assert "EU AI Act 2024/1689" in model_card
    assert "Article 50" in art50
    assert "Not Legal Advice" in art50
    assert generate_model_card_markdown(report, text_scrubber=scrubber) == model_card


def test_transparency_generators_fail_closed_on_unverified_finding() -> None:
    """Any unverified finding inside AuditReport raises UnverifiedCitationError."""
    unverified = AuditFinding.model_construct(
        risk_level=RiskLevel.HIGH,
        source_file="src/app.py",
        line_number=1,
        evidence="Raw",
        violated_clause_ref="EU AI Act Art. 5",
        chunk_id=None,
        version_date=None,
        explanation="Unverified",
        required_artifact=None,
        needs_human_review=True,
        citation_verified=False,
    )
    report = AuditReport.model_construct(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="demo",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.FAILED,
        findings=[unverified],
        needs_human_review=True,
        escalation_reasons=[],
        rejected_findings_count=1,
        verification_warnings=[],
        unresolved_cross_references=[],
        retrieved_chunks_count=0,
        retrieved_provenance=[],
        citation_retry_attempts=0,
        prefilter_assessment=PrefilterAssessment(
            repository_root_name="demo",
            scanned_python_files=1,
            requires_llm_audit=True,
            needs_human_review=True,
        ),
    )

    with pytest.raises(UnverifiedCitationError):
        generate_model_card_markdown(report)
    with pytest.raises(UnverifiedCitationError):
        generate_art50_transparency_notice_markdown(report)
    with pytest.raises(UnverifiedCitationError):
        generate_pr_summary_markdown(report)


def test_transparency_generators_escape_relative_uri_and_candidate_tags() -> None:
    """Malicious characters in relative source_file and candidate_regulatory_tags are escaped."""
    fake_secret = "AIza" + ("0" * 16)
    chunk_id = uuid4()
    assessment = PrefilterAssessment(
        repository_root_name="safe-repo",
        scanned_python_files=1,
        requires_llm_audit=True,
        needs_human_review=False,
        candidate_regulatory_tags=[
            f"eu_ai_act <script>alert(1)</script> ::warning::bad {fake_secret}"
        ],
    )
    finding = AuditFinding(
        risk_level=RiskLevel.HIGH,
        source_file=f"src/a|b`c<script>::error::pwn_{fake_secret}.py",
        line_number=9,
        evidence="Biometric endpoint",
        violated_clause_ref="EU AI Act Art. 6(2)",
        chunk_id=chunk_id,
        version_date=date(2026, 8, 2),
        explanation="High-risk model.",
        required_artifact="Conformity Assessment",
        needs_human_review=False,
        citation_verified=True,
    )
    report = AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="safe-repo",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.VERIFIED,
        findings=[finding],
        needs_human_review=False,
        prefilter_assessment=assessment,
    )
    scrubber = _FakeScrubber()

    model_card = generate_model_card_markdown(report, text_scrubber=scrubber)
    art50 = generate_art50_transparency_notice_markdown(report, text_scrubber=scrubber)
    pr_summary = generate_pr_summary_markdown(report, text_scrubber=scrubber)

    for rendered in (model_card, art50, pr_summary):
        assert fake_secret not in rendered
        assert "<script>" not in rendered
        assert "::error" not in rendered.lower()
        assert "::warning" not in rendered.lower()
        assert "\\|" in rendered
        assert "\\`" in rendered
        assert "&lt;script&gt;" in rendered
