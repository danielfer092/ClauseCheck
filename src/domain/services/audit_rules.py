"""Pure deterministic audit query routing, scope validation, and citation verification rules."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Final
from uuid import UUID

from domain.entities.audit import (
    CandidateFinding,
    CitationVerificationOutcome,
    validate_tenant_id,
)
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import NormativeChunk, SourceType
from domain.entities.prefilter import PrefilterAssessment, PrefilterSignal, SignalCategory
from domain.exceptions import (
    InvalidAuditFindingError,
    InvalidQueryError,
    TemporalValidityError,
    TenantIsolationViolationError,
    UnverifiedCitationError,
)
from domain.services.citation_verifier import verify_finding_citation

_CATEGORY_QUERY_SEEDS: Final[dict[SignalCategory, str]] = {
    SignalCategory.BIOMETRICS: "biometric identification categorization prohibited high-risk AI",
    SignalCategory.COMPUTER_VISION: "computer vision Annex III high-risk AI systems obligations",
    SignalCategory.ML_SCORING: "automated decision profiling scoring Annex III GDPR Art. 22",
    SignalCategory.GENAI_LLM: "generative AI transparency Art. 50 foundation model governance",
    SignalCategory.SHADOW_AI: "approved AI providers Shadow AI security internal policy",
    SignalCategory.DYNAMIC_IMPORT: "AI governance risk management human oversight security",
}

_TAG_QUERY_SEEDS: Final[dict[str, str]] = {
    "eu_ai_act_prohibited_biometrics": "EU AI Act Art. 5 prohibited biometric practices",
    "eu_ai_act_annex_iii": "EU AI Act Art. 6(2) Annex III high-risk AI requirements",
    "gdpr_biometric_art_9": "GDPR Art. 9 special category biometric data",
    "gdpr_automated_decision": "GDPR Art. 22 Art. 35 automated individual decision-making",
    "eu_ai_act_transparency": "EU AI Act Art. 50 transparency obligations",
    "internal_shadow_ai": "internal policy POL-AI-001 approved AI providers Shadow AI",
    "internal_genai_usage": "internal AI policy data minimisation human oversight",
    "dynamic_import_obfuscation": "security risk management human oversight Art. 9 Art. 14",
}

_RISK_ORDER: Final[dict[RiskLevel, int]] = {
    RiskLevel.MINIMAL: 0,
    RiskLevel.LIMITED: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.UNACCEPTABLE: 3,
}

_SIGNAL_CATEGORY_PRIORITY: Final[dict[SignalCategory, int]] = {
    SignalCategory.SHADOW_AI: 0,
    SignalCategory.BIOMETRICS: 1,
    SignalCategory.DYNAMIC_IMPORT: 2,
    SignalCategory.COMPUTER_VISION: 3,
    SignalCategory.ML_SCORING: 4,
    SignalCategory.GENAI_LLM: 5,
}

_TAG_PRIORITY: Final[dict[str, int]] = {
    "internal_shadow_ai": 0,
    "eu_ai_act_prohibited_biometrics": 1,
    "gdpr_biometric_art_9": 2,
    "dynamic_import_obfuscation": 3,
    "eu_ai_act_annex_iii": 4,
    "gdpr_automated_decision": 5,
    "eu_ai_act_transparency": 6,
    "internal_genai_usage": 7,
}


def _signal_query_text(signal: PrefilterSignal) -> str:
    base_seed = _CATEGORY_QUERY_SEEDS.get(signal.category, signal.category.value)
    parts = [signal.category.value.lower(), base_seed, signal.evidence]
    if signal.provider_name:
        parts.append(signal.provider_name)
    return " ".join(parts)


def build_retrieval_queries(
    assessment: PrefilterAssessment,
    *,
    max_queries: int = 5,
    force_llm_audit: bool = False,
) -> list[str]:
    """Derive risk-prioritized, diverse search queries solely from trusted signals & tags."""
    if isinstance(max_queries, bool) or max_queries < 1:
        raise InvalidQueryError("max_queries must be an integer >= 1.")

    queries: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        cleaned = " ".join(candidate.split())
        if cleaned and cleaned not in seen and len(queries) < max_queries:
            seen.add(cleaned)
            queries.append(cleaned)

    sorted_signals = sorted(
        assessment.signals,
        key=lambda sig: (
            _SIGNAL_CATEGORY_PRIORITY.get(sig.category, 99),
            sig.source_file,
            sig.line_number or 0,
            sig.provider_name or "",
            sig.evidence,
        ),
    )

    seen_buckets: set[tuple[SignalCategory, str | None]] = set()
    deferred_signals: list[PrefilterSignal] = []

    for signal in sorted_signals:
        bucket = (signal.category, signal.provider_name)
        if bucket not in seen_buckets:
            seen_buckets.add(bucket)
            _add(_signal_query_text(signal))
            if len(queries) >= max_queries:
                return queries
        else:
            deferred_signals.append(signal)

    for signal in deferred_signals:
        _add(_signal_query_text(signal))
        if len(queries) >= max_queries:
            return queries

    sorted_tags = sorted(
        assessment.candidate_regulatory_tags,
        key=lambda tag: (_TAG_PRIORITY.get(tag, 99), tag),
    )
    for tag in sorted_tags:
        _add(_TAG_QUERY_SEEDS.get(tag, tag.replace("_", " ")))
        if len(queries) >= max_queries:
            return queries

    if not queries and (assessment.requires_llm_audit or force_llm_audit):
        _add("EU AI Act GDPR risk classification internal AI governance compliance obligations")

    return queries


def validate_chunk_scope(
    chunks: Sequence[NormativeChunk],
    *,
    tenant_id: str,
    audit_date: date,
) -> list[NormativeChunk]:
    """Defense-in-depth check rejecting any cross-tenant or temporally inactive chunk."""
    clean_tenant = validate_tenant_id(tenant_id)
    deduped: dict[UUID, NormativeChunk] = {}

    for chunk in chunks:
        if chunk.source_type != SourceType.PUBLIC_LAW and chunk.tenant_id != clean_tenant:
            raise TenantIsolationViolationError(
                f"Chunk {chunk.id} belongs to tenant {chunk.tenant_id!r}, "
                f"invisible to {clean_tenant!r}."
            )
        if not chunk.is_active_on(audit_date):
            raise TemporalValidityError(
                f"Chunk {chunk.id} ({chunk.norm_name} {chunk.article_ref}) "
                f"is not active on {audit_date.isoformat()}."
            )
        deduped.setdefault(chunk.id, chunk)

    return sorted(
        deduped.values(),
        key=lambda c: (int(c.hierarchy_level), -c.valid_from.toordinal(), str(c.id)),
    )


def verify_candidate_findings(
    candidates: Sequence[CandidateFinding],
    retrieved_chunks: Sequence[NormativeChunk],
    *,
    tenant_id: str,
    audit_date: date,
    immutable_human_review: bool,
) -> CitationVerificationOutcome:
    """Verify every CandidateFinding via verify_finding_citation() + scope checks."""
    scoped_chunks = validate_chunk_scope(
        retrieved_chunks,
        tenant_id=tenant_id,
        audit_date=audit_date,
    )

    verified_findings: list[AuditFinding] = []
    rejected_reasons: list[str] = []

    for index, candidate in enumerate(candidates):
        explanation = candidate.explanation
        if candidate.hierarchy_conflict_note:
            note = candidate.hierarchy_conflict_note.strip()
            if note and note not in explanation:
                explanation = f"{explanation} [Hierarchy note: {note}]"

        required_artifact: str | None = None
        if candidate.required_artifact is not None:
            stripped_artifact = candidate.required_artifact.strip()
            required_artifact = stripped_artifact or None

        try:
            unverified_finding = AuditFinding(
                risk_level=candidate.risk_level,
                source_file=candidate.source_file,
                line_number=candidate.line_number,
                evidence=candidate.evidence,
                violated_clause_ref=candidate.violated_clause_ref,
                chunk_id=candidate.chunk_id,
                version_date=candidate.version_date,
                explanation=explanation,
                required_artifact=required_artifact,
                needs_human_review=immutable_human_review,
                citation_verified=False,
            )
            verified = verify_finding_citation(unverified_finding, scoped_chunks)
            verified_findings.append(verified)
        except (UnverifiedCitationError, InvalidAuditFindingError) as exc:
            rejected_reasons.append(f"Candidate[{index}] ({candidate.violated_clause_ref}): {exc}")

    return CitationVerificationOutcome(
        verified_findings=verified_findings,
        rejected_reasons=rejected_reasons,
        rejected_count=len(rejected_reasons),
    )


def compute_overall_risk_level(findings: Sequence[AuditFinding]) -> RiskLevel:
    """Return highest RiskLevel among verified findings, or RiskLevel.MINIMAL if empty."""
    if not findings:
        return RiskLevel.MINIMAL
    return max((finding.risk_level for finding in findings), key=lambda level: _RISK_ORDER[level])
