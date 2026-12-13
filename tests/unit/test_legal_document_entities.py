"""Unit tests for ParsedClauseDraft and ParsedLegalDocument domain entities."""

from __future__ import annotations

from datetime import date

import pytest
from pydantic import ValidationError

from domain.entities.legal_document import ParsedClauseDraft, ParsedLegalDocument
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.exceptions import (
    InvalidNormativeChunkError,
    LegalDocumentParseError,
    TemporalValidityError,
)


def test_parsed_legal_document_preserves_provenance_and_canonicalizes_refs() -> None:
    """Canonicalize refs, preserve document/section provenance, and enforce immutability."""
    clause = ParsedClauseDraft(
        article_ref="Article 5.1.a",
        content="  Prohibited subliminal manipulation techniques.  ",
        valid_from=date(2025, 2, 2),
        valid_until=None,
        cross_references=["Anexo III", "Art. 5(1)(a)", "anexo iii"],
        section_path="  Chapter II > Prohibited AI Practices  ",
    )
    doc = ParsedLegalDocument(
        source_document="  data/legal_corpus/public/eu_ai_act_2024_1689.yaml  ",
        norm_name="  EU AI Act  ",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        default_valid_from=date(2026, 8, 2),
        default_valid_until=None,
        clauses=[clause],
    )
    assert doc.source_document == "data/legal_corpus/public/eu_ai_act_2024_1689.yaml"
    assert doc.norm_name == "EU AI Act"
    assert doc.clauses[0].article_ref == "Art. 5(1)(a)"
    assert doc.clauses[0].cross_references == ["Annex III"]
    assert doc.clauses[0].section_path == "Chapter II > Prohibited AI Practices"

    with pytest.raises(ValidationError):
        doc.norm_name = "Changed"  # type: ignore[misc]


def test_parsed_clause_draft_rejects_invalid_dates_and_blank_content() -> None:
    """Reject valid_until < valid_from and blank content."""
    with pytest.raises(TemporalValidityError):
        ParsedClauseDraft(
            article_ref="Art. 6",
            content="Classification rules.",
            valid_from=date(2026, 8, 2),
            valid_until=date(2026, 8, 1),
        )

    with pytest.raises(InvalidNormativeChunkError):
        ParsedClauseDraft(
            article_ref="Art. 6",
            content="   ",
            valid_from=date(2026, 8, 2),
        )


def test_parsed_legal_document_rejects_empty_clauses_duplicates_and_bad_hierarchy() -> None:
    """Enforce non-empty clauses, unique (article_ref, valid_from), and hierarchy pairing."""
    with pytest.raises(LegalDocumentParseError):
        ParsedLegalDocument(
            source_document="empty.yaml",
            norm_name="EU AI Act",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            default_valid_from=date(2026, 8, 2),
            clauses=[],
        )

    c1 = ParsedClauseDraft(
        article_ref="Article 6",
        content="Version A",
        valid_from=date(2026, 8, 2),
    )
    c2 = ParsedClauseDraft(
        article_ref="Art. 6",
        content="Duplicate version",
        valid_from=date(2026, 8, 2),
    )
    with pytest.raises(LegalDocumentParseError):
        ParsedLegalDocument(
            source_document="dup.yaml",
            norm_name="EU AI Act",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            default_valid_from=date(2026, 8, 2),
            clauses=[c1, c2],
        )

    with pytest.raises(InvalidNormativeChunkError):
        ParsedLegalDocument(
            source_document="bad_hierarchy.yaml",
            norm_name="Corporate Policy",
            source_type=SourceType.INTERNAL_POLICY,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            default_valid_from=date(2026, 1, 1),
            clauses=[c1],
        )
