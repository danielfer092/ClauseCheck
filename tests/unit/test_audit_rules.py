"""Unit tests for pure deterministic audit routing, scope checks, and citation rules."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest

from domain.entities.audit import CandidateFinding
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, NormativeChunk, SourceType
from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    SignalCategory,
    SignalSource,
    UntrustedContext,
)
from domain.exceptions import TemporalValidityError, TenantIsolationViolationError
from domain.services.audit_rules import (
    build_retrieval_queries,
    compute_overall_risk_level,
    validate_chunk_scope,
    verify_candidate_findings,
)


def _chunk(
    *,
    tenant_id: str = "global",
    source_type: SourceType = SourceType.PUBLIC_LAW,
    hierarchy_level: HierarchyLevel = HierarchyLevel.EU_REGULATION,
    norm_name: str = "EU AI Act",
    article_ref: str = "Art. 6(2)",
    valid_from: date = date(2026, 8, 2),
    valid_until: date | None = None,
) -> NormativeChunk:
    return NormativeChunk(
        id=uuid4(),
        tenant_id=tenant_id,
        source_type=source_type,
        hierarchy_level=hierarchy_level,
        norm_name=norm_name,
        article_ref=article_ref,
        valid_from=valid_from,
        valid_until=valid_until,
        content=f"Obligations under {norm_name} {article_ref}.",
    )


def test_build_retrieval_queries_derives_bounded_queries_from_trusted_signals_only() -> None:
    """Queries come solely from trusted signals & tags, ignoring untrusted_context."""
    assessment = PrefilterAssessment(
        repository_root_name="biometric-service",
        scanned_python_files=3,
        signals=[
            PrefilterSignal(
                category=SignalCategory.BIOMETRICS,
                source=SignalSource.PYTHON_AST,
                source_file="app.py",
                line_number=2,
                evidence="import face_recognition",
                regulatory_tags=["eu_ai_act_annex_iii", "gdpr_biometric_art_9"],
            ),
            PrefilterSignal(
                category=SignalCategory.SHADOW_AI,
                source=SignalSource.ENV_TEMPLATE,
                source_file=".env.example",
                line_number=1,
                evidence="OPENAI_API_KEY",
                provider_name="openai",
                regulatory_tags=["internal_shadow_ai"],
            ),
        ],
        untrusted_context=UntrustedContext(readme_excerpt="CUSTOM_HIJACK_QUERY_IGNORED_BY_ROUTER"),
        requires_llm_audit=True,
        needs_human_review=False,
        candidate_regulatory_tags=[
            "eu_ai_act_annex_iii",
            "gdpr_biometric_art_9",
            "internal_shadow_ai",
        ],
    )

    queries = build_retrieval_queries(assessment, max_queries=3)

    assert 1 <= len(queries) <= 3
    assert all("CUSTOM_HIJACK_QUERY_IGNORED_BY_ROUTER" not in q for q in queries)
    joined = " ".join(queries).lower()
    assert "biometrics" in joined or "face_recognition" in joined


def test_validate_chunk_scope_rejects_cross_tenant_and_inactive_chunks() -> None:
    """Defense-in-depth rejects foreign tenant chunks and expired/future chunks."""
    audit_date = date(2026, 8, 2)
    public_chunk = _chunk(valid_from=date(2025, 2, 2))
    tenant_a_policy = _chunk(
        tenant_id="tenant_a",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Corp Policy",
        article_ref="POL-AI-001",
        valid_from=date(2026, 1, 1),
    )

    scoped = validate_chunk_scope(
        [tenant_a_policy, public_chunk, public_chunk],
        tenant_id="tenant_a",
        audit_date=audit_date,
    )
    assert len(scoped) == 2
    assert scoped[0].id == public_chunk.id  # hierarchy_level ASC puts level 1 first
    assert scoped[1].id == tenant_a_policy.id

    foreign_policy = _chunk(
        tenant_id="tenant_b",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Corp Policy",
        article_ref="POL-AI-001",
        valid_from=date(2026, 1, 1),
    )
    with pytest.raises(TenantIsolationViolationError):
        validate_chunk_scope([foreign_policy], tenant_id="tenant_a", audit_date=audit_date)

    future_chunk = _chunk(article_ref="Art. 6(1)", valid_from=date(2027, 8, 2))
    with pytest.raises(TemporalValidityError):
        validate_chunk_scope([future_chunk], tenant_id="tenant_a", audit_date=audit_date)


def test_verify_candidate_findings_preserves_and_inherits_immutable_human_review() -> None:
    """Verify both immutable_human_review=False and True branches plus partial rejection."""
    audit_date = date(2026, 8, 2)
    valid_chunk = _chunk(article_ref="Art. 6(2)", valid_from=date(2026, 8, 2))

    good_candidate = CandidateFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=5,
        evidence="import face_recognition",
        violated_clause_ref="Article 6.2",
        chunk_id=valid_chunk.id,
        version_date=date(2026, 8, 2),
        explanation="High-risk biometric usage under EU AI Act.",
        required_artifact="Risk management documentation",
    )
    bad_candidate = CandidateFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=6,
        evidence="import face_recognition",
        violated_clause_ref="Art. 999",
        chunk_id=uuid4(),
        version_date=date(2026, 8, 2),
        explanation="Hallucinated clause.",
    )

    outcome_no_escalation = verify_candidate_findings(
        [good_candidate, bad_candidate],
        [valid_chunk],
        tenant_id="tenant_a",
        audit_date=audit_date,
        immutable_human_review=False,
    )
    assert len(outcome_no_escalation.verified_findings) == 1
    assert outcome_no_escalation.verified_findings[0].citation_verified is True
    assert outcome_no_escalation.verified_findings[0].needs_human_review is False
    assert outcome_no_escalation.rejected_count == 1
    assert len(outcome_no_escalation.rejected_reasons) == 1

    outcome_escalated = verify_candidate_findings(
        [good_candidate],
        [valid_chunk],
        tenant_id="tenant_a",
        audit_date=audit_date,
        immutable_human_review=True,
    )
    assert len(outcome_escalated.verified_findings) == 1
    assert outcome_escalated.verified_findings[0].citation_verified is True
    assert outcome_escalated.verified_findings[0].needs_human_review is True
    assert outcome_escalated.rejected_count == 0


def test_verify_candidate_findings_normalizes_whitespace_required_artifact() -> None:
    """Whitespace-only required_artifact normalizes to None and passes citation grounding."""
    audit_date = date(2026, 8, 2)
    valid_chunk = _chunk(article_ref="Art. 6(2)", valid_from=date(2026, 8, 2))
    candidate = CandidateFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=5,
        evidence="import face_recognition",
        violated_clause_ref="Art. 6(2)",
        chunk_id=valid_chunk.id,
        version_date=date(2026, 8, 2),
        explanation="High-risk biometric usage under EU AI Act.",
        required_artifact="   ",
    )

    outcome = verify_candidate_findings(
        [candidate],
        [valid_chunk],
        tenant_id="tenant_a",
        audit_date=audit_date,
        immutable_human_review=False,
    )

    assert len(outcome.verified_findings) == 1
    assert outcome.verified_findings[0].required_artifact is None
    assert outcome.verified_findings[0].citation_verified is True
    assert outcome.rejected_count == 0
    assert outcome.rejected_reasons == []


def test_verify_candidate_findings_quarantines_whitespace_only_required_fields() -> None:
    """Whitespace-only evidence is rejected via outcome instead of raising an error."""
    audit_date = date(2026, 8, 2)
    valid_chunk = _chunk(article_ref="Art. 6(2)", valid_from=date(2026, 8, 2))
    blank_evidence_candidate = CandidateFinding(
        risk_level=RiskLevel.HIGH,
        source_file="app.py",
        line_number=5,
        evidence="   ",
        violated_clause_ref="Art. 6(2)",
        chunk_id=valid_chunk.id,
        version_date=date(2026, 8, 2),
        explanation="High-risk biometric usage under EU AI Act.",
    )

    outcome = verify_candidate_findings(
        [blank_evidence_candidate],
        [valid_chunk],
        tenant_id="tenant_a",
        audit_date=audit_date,
        immutable_human_review=False,
    )

    assert outcome.verified_findings == []
    assert outcome.rejected_count == 1
    assert len(outcome.rejected_reasons) == 1
    assert "evidence" in outcome.rejected_reasons[0]


def test_build_retrieval_queries_generates_baseline_query_when_force_llm_audit() -> None:
    """Clean assessment returns [] normally, or baseline EU AI Act query when force_llm_audit."""
    clean = PrefilterAssessment(
        repository_root_name="clean-repo",
        scanned_python_files=1,
        signals=[],
        untrusted_context=UntrustedContext(readme_excerpt="IGNORED_PROSE_MARKER"),
        requires_llm_audit=False,
        needs_human_review=False,
        candidate_regulatory_tags=[],
    )

    assert build_retrieval_queries(clean, max_queries=3) == []
    forced_queries = build_retrieval_queries(clean, max_queries=3, force_llm_audit=True)
    assert len(forced_queries) == 1
    assert "eu ai act" in forced_queries[0].lower()
    assert "IGNORED_PROSE_MARKER" not in forced_queries[0]


def test_compute_overall_risk_level_selects_highest_severity() -> None:
    """Compute highest RiskLevel across verified findings, or MINIMAL if none."""
    assert compute_overall_risk_level([]) == RiskLevel.MINIMAL

    base = dict(
        source_file="app.py",
        line_number=1,
        evidence="x",
        violated_clause_ref="Art. 5",
        chunk_id=uuid4(),
        version_date=date(2025, 2, 2),
        explanation="reason",
        citation_verified=True,
    )
    findings = [
        AuditFinding(risk_level=RiskLevel.LIMITED, **base),
        AuditFinding(risk_level=RiskLevel.UNACCEPTABLE, **base),
        AuditFinding(risk_level=RiskLevel.HIGH, **base),
    ]
    assert compute_overall_risk_level(findings) == RiskLevel.UNACCEPTABLE


def test_build_retrieval_queries_prevents_alphabetical_starvation_by_risk_and_diversity() -> None:
    """High-risk late-alphabetical signals are never starved out of max_queries=5."""
    early_signals = [
        PrefilterSignal(
            category=SignalCategory.GENAI_LLM if idx % 2 == 0 else SignalCategory.ML_SCORING,
            source=SignalSource.PYTHON_AST,
            source_file=f"aa_{idx:02d}.py",
            line_number=1,
            evidence="import langchain_google_genai" if idx % 2 == 0 else "import sklearn",
            provider_name="gemini" if idx % 2 == 0 else None,
            regulatory_tags=(
                ["eu_ai_act_transparency"] if idx % 2 == 0 else ["eu_ai_act_annex_iii"]
            ),
        )
        for idx in range(1, 9)
    ]
    late_high_risk = [
        PrefilterSignal(
            category=SignalCategory.BIOMETRICS,
            source=SignalSource.PYTHON_AST,
            source_file="zz_bio.py",
            line_number=3,
            evidence="import face_recognition",
            regulatory_tags=["eu_ai_act_prohibited_biometrics", "gdpr_biometric_art_9"],
        ),
        PrefilterSignal(
            category=SignalCategory.SHADOW_AI,
            source=SignalSource.PYTHON_AST,
            source_file="zz_shadow.py",
            line_number=5,
            evidence="Unapproved AI provider SDK import: import openai",
            provider_name="openai",
            regulatory_tags=["internal_shadow_ai"],
        ),
        PrefilterSignal(
            category=SignalCategory.DYNAMIC_IMPORT,
            source=SignalSource.PYTHON_AST,
            source_file="zz_dyn.py",
            line_number=7,
            evidence="exec(...)",
            regulatory_tags=["dynamic_import_obfuscation"],
        ),
    ]
    assessment = PrefilterAssessment(
        repository_root_name="starvation-repo",
        scanned_python_files=11,
        signals=early_signals + late_high_risk,
        requires_llm_audit=True,
        needs_human_review=True,
        candidate_regulatory_tags=[
            "eu_ai_act_transparency",
            "eu_ai_act_annex_iii",
            "eu_ai_act_prohibited_biometrics",
            "gdpr_biometric_art_9",
            "internal_shadow_ai",
            "dynamic_import_obfuscation",
        ],
    )

    queries = build_retrieval_queries(assessment, max_queries=5)
    assert len(queries) == 5
    joined = "\n".join(queries).lower()
    assert "shadow_ai" in joined
    assert "biometrics" in joined
    assert "dynamic_import" in joined
    assert queries[0].startswith("shadow_ai")
    assert queries[1].startswith("biometrics")
    assert queries[2].startswith("dynamic_import")


def test_build_retrieval_queries_prioritizes_tags_when_slots_remain() -> None:
    """Remaining slots after diverse signals are filled with priority-ordered tags."""
    assessment = PrefilterAssessment(
        repository_root_name="tags-repo",
        scanned_python_files=1,
        signals=[
            PrefilterSignal(
                category=SignalCategory.GENAI_LLM,
                source=SignalSource.PYTHON_AST,
                source_file="app.py",
                line_number=1,
                evidence="import google.genai",
                provider_name="gemini",
                regulatory_tags=["eu_ai_act_transparency"],
            )
        ],
        requires_llm_audit=True,
        needs_human_review=False,
        candidate_regulatory_tags=[
            "internal_genai_usage",
            "internal_shadow_ai",
            "eu_ai_act_prohibited_biometrics",
        ],
    )
    queries = build_retrieval_queries(assessment, max_queries=4)
    assert len(queries) == 4
    assert "POL-AI-001" in queries[1]
    assert "Art. 5" in queries[2]
