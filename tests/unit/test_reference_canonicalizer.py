"""Unit tests for pure domain canonicalization of normative article references."""

from __future__ import annotations

import pytest

from domain.exceptions import InvalidNormativeChunkError
from domain.services.reference_canonicalizer import (
    canonicalize_article_ref,
    canonicalize_cross_references,
    extract_inline_references,
)


@pytest.mark.parametrize(
    ("raw_ref", "expected"),
    [
        ("Article 6", "Art. 6"),
        ("Art. 6", "Art. 6"),
        ("art 6", "Art. 6"),
        ("Artículo 6", "Art. 6"),
        ("Articulo   6", "Art. 6"),
        ("Art. 52a", "Art. 52a"),
        ("Article 6(1)", "Art. 6(1)"),
        ("Art. 6.1", "Art. 6(1)"),
        ("Artículo 6 (1)", "Art. 6(1)"),
        ("Article 5(1)(a)", "Art. 5(1)(a)"),
        ("Art. 5.1.a", "Art. 5(1)(a)"),
        ("Artículo 5 (1) (A)", "Art. 5(1)(a)"),
        ("Art. 5(1)(a)(i)", "Art. 5(1)(a)(i)"),
        ("Art. 5.1.a.i", "Art. 5(1)(a)(i)"),
        ("Annex III", "Annex III"),
        ("Anexo III", "Annex III"),
        ("annex iii", "Annex III"),
        ("Anexo I", "Annex I"),
        ("Recital 42", "Recital 42"),
        ("Considerando 42", "Recital 42"),
        ("Section 3.1", "Section 3.1"),
        ("Sección 3.1", "Section 3.1"),
        ("Seccion 3.1a", "Section 3.1a"),
        ("Clause 4", "Clause 4"),
        ("Cláusula 4.2", "Clause 4.2"),
        ("POL-01", "POL-01"),
        ("Sec. 4.2", "Sec. 4.2"),
        ("Policy 2.1", "Policy 2.1"),
        ("GDPR Art. 32", "GDPR Art. 32"),
    ],
)
def test_canonicalize_article_ref_normalizes_multilingual_variants(
    raw_ref: str,
    expected: str,
) -> None:
    """Normalize multilingual article, sub-clause, annex, recital, and section variants."""
    assert canonicalize_article_ref(raw_ref) == expected


@pytest.mark.parametrize("bad_ref", ["", "   ", "\n\t", None, 123])
def test_canonicalize_article_ref_rejects_blank_or_non_string(bad_ref: object) -> None:
    """Reject empty, whitespace-only, or non-string reference inputs."""
    with pytest.raises(InvalidNormativeChunkError):
        canonicalize_article_ref(bad_ref)  # type: ignore[arg-type]


def test_canonicalize_cross_references_deduplicates_skips_blank_and_strips_self() -> None:
    """Deduplicate preserving order, skip blank items, and remove self-references."""
    result = canonicalize_cross_references(
        [
            "  Anexo III ",
            "",
            "   ",
            "Article 6(2)",
            "annex iii",
            "Art. 5.1.a",
            "Artículo 5 (1) (a)",
        ],
        self_ref="Article 5(1)(a)",
    )
    assert result == ["Annex III", "Art. 6(2)"]


def test_canonicalize_cross_references_rejects_non_string_entries() -> None:
    """Reject non-string entries inside cross-references."""
    with pytest.raises(InvalidNormativeChunkError):
        canonicalize_cross_references(["Art. 6", 42])  # type: ignore[list-item]


def test_extract_inline_references_finds_multilingual_citations() -> None:
    """Extract canonical inline citations from legal clause text excluding self_ref."""
    text = (
        "High-risk AI systems under Article 6(2) and Anexo III must also comply with "
        "Artículo 5 (1) (a), Recital 42, and Art. 50."
    )
    refs = extract_inline_references(text, self_ref="Art. 6(2)")
    assert refs == ["Annex III", "Art. 5(1)(a)", "Recital 42", "Art. 50"]
