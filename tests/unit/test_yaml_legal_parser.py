"""Unit tests for YamlLegalDocumentParser and the curated MVP seed corpus."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.exceptions import LegalDocumentParseError
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_CORPUS_DIR = PROJECT_ROOT / "data" / "legal_corpus" / "public"
INTERNAL_POLICY_TEMPLATE = (
    PROJECT_ROOT / "data" / "legal_corpus" / "templates" / "internal_ai_policy_sample.yaml"
)


async def test_yaml_parser_handles_overrides_inline_refs_and_provenance(
    tmp_path: Path,
) -> None:
    """Parse YAML, apply clause date overrides, merge inline refs, and preserve provenance."""
    doc_path = tmp_path / "sample_norm.yaml"
    doc_path.write_text(
        """
norm_name: "Sample Regulation"
source_type: "public_law"
hierarchy_level: 1
default_valid_from: "2026-08-02"
clauses:
  - article_ref: "Article 5(1)(a)"
    section_path: "Chapter II > Prohibited Practices"
    valid_from: "2025-02-02"
    cross_references: ["Anexo III"]
    content: "Systems violating Art. 5(1)(a) and Article 6(2) are prohibited."
  - article_ref: "Art. 6(2)"
    section_path: "Chapter III > Classification"
    content: "Refer to Annex III for high-risk domains."
""".strip(),
        encoding="utf-8",
    )

    parser = YamlLegalDocumentParser(workspace_root=tmp_path)
    docs = await parser.parse_source(str(doc_path))

    assert len(docs) == 1
    doc = docs[0]
    assert doc.source_document == "sample_norm.yaml"
    assert doc.norm_name == "Sample Regulation"
    assert len(doc.clauses) == 2

    c1, c2 = doc.clauses
    assert c1.article_ref == "Art. 5(1)(a)"
    assert c1.valid_from == date(2025, 2, 2)
    assert c1.section_path == "Chapter II > Prohibited Practices"
    assert c1.cross_references == ["Annex III", "Art. 6(2)"]

    assert c2.article_ref == "Art. 6(2)"
    assert c2.valid_from == date(2026, 8, 2)
    assert c2.cross_references == ["Annex III"]


async def test_curated_mvp_seed_corpus_parses_all_sources_and_staggered_waves() -> None:
    """Validate EU AI Act staggered waves, GDPR, AEPD, and simulated internal policy."""
    parser = YamlLegalDocumentParser(workspace_root=PROJECT_ROOT)

    public_docs = await parser.parse_source(str(PUBLIC_CORPUS_DIR))
    by_name = {doc.norm_name: doc for doc in public_docs}
    assert {"EU AI Act", "GDPR", "AEPD AI Guidelines"}.issubset(by_name.keys())

    ai_act = by_name["EU AI Act"]
    assert ai_act.source_type == SourceType.PUBLIC_LAW
    assert ai_act.hierarchy_level == HierarchyLevel.EU_REGULATION
    assert ai_act.source_document == "data/legal_corpus/public/eu_ai_act_2024_1689.yaml"

    wave_dates = {clause.valid_from for clause in ai_act.clauses}
    assert wave_dates == {
        date(2025, 2, 2),
        date(2025, 8, 2),
        date(2026, 8, 2),
        date(2027, 8, 2),
    }

    by_ref = {clause.article_ref: clause for clause in ai_act.clauses}
    wave_6m = {"Art. 4", *(f"Art. 5(1)({letter})" for letter in "abcdefgh")}
    wave_12m = {"Art. 51", "Art. 53", "Art. 55"}
    wave_24m = {
        "Art. 6(2)",
        "Annex III",
        "Art. 9",
        "Art. 10",
        "Art. 11",
        "Annex IV",
        "Art. 12",
        "Art. 13",
        "Art. 14",
        "Art. 15",
        "Art. 26",
        "Art. 27",
        "Art. 50",
    }
    wave_36m = {"Art. 6(1)", "Annex I"}

    assert wave_6m | wave_12m | wave_24m | wave_36m == set(by_ref.keys())
    assert all(by_ref[ref].valid_from == date(2025, 2, 2) for ref in wave_6m)
    assert all(by_ref[ref].valid_from == date(2025, 8, 2) for ref in wave_12m)
    assert all(by_ref[ref].valid_from == date(2026, 8, 2) for ref in wave_24m)
    assert all(by_ref[ref].valid_from == date(2027, 8, 2) for ref in wave_36m)

    assert "Annex III" in by_ref["Art. 6(2)"].cross_references
    assert "Annex IV" in by_ref["Art. 11"].cross_references
    assert "Annex I" in by_ref["Art. 6(1)"].cross_references
    assert all(f"({idx})" in by_ref["Annex III"].content for idx in range(1, 9))
    assert all(clause.section_path for clause in ai_act.clauses)

    gdpr = by_name["GDPR"]
    assert gdpr.hierarchy_level == HierarchyLevel.EU_REGULATION
    assert gdpr.default_valid_from == date(2018, 5, 25)
    assert {
        "Art. 5",
        "Art. 6",
        "Art. 9",
        "Art. 13",
        "Art. 14",
        "Art. 22",
        "Art. 25",
        "Art. 32",
        "Art. 35",
    } == {c.article_ref for c in gdpr.clauses}
    assert all(c.valid_from == date(2018, 5, 25) for c in gdpr.clauses)

    aepd = by_name["AEPD AI Guidelines"]
    assert aepd.hierarchy_level == HierarchyLevel.OFFICIAL_GUIDELINE
    assert {
        "Section 3.1",
        "Section 4.1",
        "Section 4.2",
        "Section 5.1",
        "Section 5.2",
        "Section 6.1",
        "Section 7.1",
    } == {c.article_ref for c in aepd.clauses}

    internal_docs = await parser.parse_source(str(INTERNAL_POLICY_TEMPLATE))
    assert len(internal_docs) == 1
    internal = internal_docs[0]
    assert internal.source_type == SourceType.INTERNAL_POLICY
    assert internal.hierarchy_level == HierarchyLevel.INTERNAL_POLICY
    assert len(internal.clauses) == 7
    assert {f"POL-AI-00{i}" for i in range(1, 7)} == {c.article_ref for c in internal.clauses}
    assert any(
        c.article_ref == "POL-AI-001" and c.valid_until == date(2025, 12, 31)
        for c in internal.clauses
    )
    active_by_ref = {c.article_ref: c for c in internal.clauses if c.valid_until is None}
    assert {"Art. 6(2)", "Annex III", "Art. 27", "Art. 35"}.issubset(
        set(active_by_ref["POL-AI-006"].cross_references)
    )


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "source_type: public_law\nhierarchy_level: 1\ndefault_valid_from: 2026-08-02\nclauses: []",
        (
            "norm_name: Bad Dates\nsource_type: public_law\nhierarchy_level: 1\n"
            "default_valid_from: not-a-date\nclauses:\n"
            "  - article_ref: Art. 1\n    content: Test\n"
        ),
        (
            "norm_name: Inverted\nsource_type: public_law\nhierarchy_level: 1\n"
            "default_valid_from: 2026-08-02\nclauses:\n"
            "  - article_ref: Art. 1\n    valid_from: 2026-08-02\n"
            "    valid_until: 2026-08-01\n    content: Test\n"
        ),
        (
            "norm_name: Empty\nsource_type: public_law\nhierarchy_level: 1\n"
            "default_valid_from: 2026-08-02\nclauses: []\n"
        ),
        (
            "norm_name: Dup\nsource_type: public_law\nhierarchy_level: 1\n"
            "default_valid_from: 2026-08-02\nclauses:\n"
            "  - article_ref: Article 6\n    content: First\n"
            "  - article_ref: Art. 6\n    content: Second\n"
        ),
        "norm_name: !!python/object/apply:os.system ['echo pwned']",
    ],
)
async def test_yaml_parser_rejects_malformed_or_unsafe_documents(
    tmp_path: Path,
    bad_yaml: str,
) -> None:
    """Fail loudly with LegalDocumentParseError on schema violations or unsafe YAML tags."""
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text(bad_yaml, encoding="utf-8")

    parser = YamlLegalDocumentParser(workspace_root=tmp_path)
    with pytest.raises(LegalDocumentParseError):
        await parser.parse_source(str(bad_file))


async def test_yaml_parser_rejects_missing_source_path(tmp_path: Path) -> None:
    """Raise LegalDocumentParseError when source_path does not exist."""
    parser = YamlLegalDocumentParser(workspace_root=tmp_path)
    with pytest.raises(LegalDocumentParseError):
        await parser.parse_source(str(tmp_path / "does_not_exist.yaml"))
