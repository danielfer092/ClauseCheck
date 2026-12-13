"""Unit tests for AuditFinding entity and deterministic citation verification."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError

from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, NormativeChunk, SourceType
from domain.exceptions import InvalidAuditFindingError, UnverifiedCitationError
from domain.services.citation_verifier import verify_finding_citation


def _sample_chunk() -> NormativeChunk:
    return NormativeChunk(
        id=uuid4(),
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 50",
        valid_from=date(2026, 8, 2),
        content="Providers of AI systems shall ensure outputs are marked as synthetic.",
    )


def test_valid_unverified_and_verified_audit_finding() -> None:
    """Construct valid unverified and grounded verified AuditFinding instances."""
    chunk = _sample_chunk()
    unverified = AuditFinding(
        risk_level=RiskLevel.LIMITED,
        source_file="  src/app.py ",
        line_number=42,
        evidence=" response = llm.generate(prompt) ",
        violated_clause_ref=" Art. 50 ",
        chunk_id=chunk.id,
        version_date=chunk.valid_from,
        explanation=" Missing synthetic content disclosure. ",
        required_artifact=" Transparency Notice ",
        needs_human_review=False,
        citation_verified=False,
    )
    assert unverified.source_file == "src/app.py"
    assert unverified.violated_clause_ref == "Art. 50"
    assert unverified.required_artifact == "Transparency Notice"
    assert unverified.citation_verified is False

    verified = AuditFinding(
        risk_level=RiskLevel.HIGH,
        source_file="src/biometrics.py",
        evidence="face_recognition.identify(frame)",
        violated_clause_ref="Art. 50",
        chunk_id=chunk.id,
        version_date=chunk.valid_from,
        explanation="Unmarked synthetic output.",
        citation_verified=True,
    )
    assert verified.citation_verified is True


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("source_file", "   "),
        ("evidence", ""),
        ("violated_clause_ref", "  \t "),
        ("explanation", ""),
        ("required_artifact", "   "),
        ("line_number", 0),
        ("line_number", -5),
    ],
)
def test_audit_finding_rejects_invalid_fields(field_name: str, bad_value: object) -> None:
    """Reject blank required/optional strings and non-positive line numbers."""
    kwargs: dict[str, object] = {
        "risk_level": RiskLevel.HIGH,
        "source_file": "src/main.py",
        "line_number": 10,
        "evidence": "import cv2",
        "violated_clause_ref": "Art. 6",
        "explanation": "Potential biometric categorization.",
    }
    kwargs[field_name] = bad_value
    with pytest.raises(InvalidAuditFindingError):
        AuditFinding(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("chunk_id", "version_date"),
    [
        (None, date(2026, 8, 2)),
        (uuid4(), None),
        (None, None),
    ],
)
def test_verified_finding_requires_chunk_id_and_version_date(
    chunk_id: object,
    version_date: object,
) -> None:
    """Constructing citation_verified=True without grounding keys raises UnverifiedCitationError."""
    with pytest.raises(UnverifiedCitationError):
        AuditFinding(
            risk_level=RiskLevel.HIGH,
            source_file="src/main.py",
            evidence="face_recognition.identify(frame)",
            violated_clause_ref="Art. 50",
            chunk_id=chunk_id,  # type: ignore[arg-type]
            version_date=version_date,  # type: ignore[arg-type]
            explanation="Missing grounding.",
            citation_verified=True,
        )


def test_verify_finding_citation_succeeds_on_exact_match() -> None:
    """Return a new verified AuditFinding when retrieved chunks contain an exact match."""
    chunk = _sample_chunk()
    candidate = AuditFinding(
        risk_level=RiskLevel.LIMITED,
        source_file="src/chat.py",
        evidence="chatbot_reply()",
        violated_clause_ref="Art. 50",
        chunk_id=chunk.id,
        version_date=chunk.valid_from,
        explanation="User-facing chatbot requires transparency notice.",
        citation_verified=False,
    )

    verified = verify_finding_citation(candidate, [chunk])
    assert verified.citation_verified is True
    assert candidate.citation_verified is False
    assert verified.chunk_id == chunk.id
    assert verified.version_date == chunk.valid_from


def test_verify_finding_citation_rejects_missing_or_mismatched_chunks() -> None:
    """Raise UnverifiedCitationError on empty retrieved list or any grounding mismatch."""
    chunk = _sample_chunk()
    base = AuditFinding(
        risk_level=RiskLevel.LIMITED,
        source_file="src/chat.py",
        evidence="chatbot_reply()",
        violated_clause_ref=chunk.article_ref,
        chunk_id=chunk.id,
        version_date=chunk.valid_from,
        explanation="Disclosure required.",
        citation_verified=False,
    )

    with pytest.raises(UnverifiedCitationError):
        verify_finding_citation(base, [])

    wrong_id = base.model_copy(update={"chunk_id": uuid4()})
    with pytest.raises(UnverifiedCitationError):
        verify_finding_citation(wrong_id, [chunk])

    wrong_article = base.model_copy(update={"violated_clause_ref": "Art. 99"})
    with pytest.raises(UnverifiedCitationError):
        verify_finding_citation(wrong_article, [chunk])

    wrong_date = base.model_copy(update={"version_date": date(2025, 2, 2)})
    with pytest.raises(UnverifiedCitationError):
        verify_finding_citation(wrong_date, [chunk])

    missing_keys = base.model_copy(update={"chunk_id": None, "version_date": None})
    with pytest.raises(UnverifiedCitationError):
        verify_finding_citation(missing_keys, [chunk])


def test_audit_finding_is_frozen_and_forbids_extra_fields() -> None:
    """Verify frozen immutability and extra='forbid' on AuditFinding."""
    finding = AuditFinding(
        risk_level=RiskLevel.MINIMAL,
        source_file="src/util.py",
        evidence="print('ok')",
        violated_clause_ref="Art. 1",
        explanation="No risk.",
    )
    with pytest.raises(ValidationError):
        finding.explanation = "changed"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        AuditFinding(
            risk_level=RiskLevel.MINIMAL,
            source_file="src/util.py",
            evidence="print('ok')",
            violated_clause_ref="Art. 1",
            explanation="No risk.",
            extra_attr=123,  # type: ignore[call-arg]
        )


def test_verify_finding_citation_matches_canonical_multilingual_variants() -> None:
    """Verify canonical article_ref matching for lettered sub-clauses such as Art. 5(1)(a)."""
    chunk = NormativeChunk(
        id=uuid4(),
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 5(1)(a)",
        valid_from=date(2025, 2, 2),
        content="Prohibited subliminal manipulation.",
    )
    candidate = AuditFinding(
        risk_level=RiskLevel.UNACCEPTABLE,
        source_file="src/manipulator.py",
        evidence="subliminal_nudge()",
        violated_clause_ref="Artículo 5 (1) (a)",
        chunk_id=chunk.id,
        version_date=chunk.valid_from,
        explanation="Uses subliminal techniques.",
        citation_verified=False,
    )

    verified = verify_finding_citation(candidate, [chunk])
    assert verified.citation_verified is True
    assert verified.chunk_id == chunk.id
