"""Unit tests for NormativeChunk entity and domain validation invariants."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

import pytest
from pydantic import ValidationError

from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import (
    EmbeddingDimensionError,
    InvalidNormativeChunkError,
    TemporalValidityError,
    TenantIsolationViolationError,
)


def _valid_embedding(value: float = 0.01) -> list[float]:
    return [value] * EMBEDDING_DIMENSION


def test_valid_public_law_and_internal_policy_chunks() -> None:
    """Valid public_law (levels 1..3, global) and internal_policy (level 4, tenant) succeed."""
    for level in (
        HierarchyLevel.EU_REGULATION,
        HierarchyLevel.NATIONAL_LAW,
        HierarchyLevel.OFFICIAL_GUIDELINE,
    ):
        public_chunk = NormativeChunk(
            id=uuid4(),
            tenant_id=f"  {GLOBAL_TENANT_ID}  ",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=level,
            norm_name="  EU AI Act  ",
            article_ref=" Art. 6 ",
            valid_from=date(2026, 8, 2),
            valid_until=None,
            cross_references=[" Annex III ", "", "Art. 50", "Annex III"],
            content=" High-risk classification rules. ",
            embedding=_valid_embedding(),
        )
        assert public_chunk.tenant_id == GLOBAL_TENANT_ID
        assert public_chunk.norm_name == "EU AI Act"
        assert public_chunk.article_ref == "Art. 6"
        assert public_chunk.cross_references == ["Annex III", "Art. 50"]
        assert public_chunk.content == "High-risk classification rules."
        assert public_chunk.embedding is not None
        assert len(public_chunk.embedding) == 768

    policy_chunk = NormativeChunk(
        tenant_id="  acme-corp  ",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME AI Governance Policy",
        article_ref="Policy 2.1",
        valid_from=date(2026, 1, 1),
        valid_until=date(2026, 12, 31),
        content="No unapproved external LLM APIs.",
    )
    assert policy_chunk.tenant_id == "acme-corp"
    assert policy_chunk.embedding is None


@pytest.mark.parametrize(
    ("tenant_id", "source_type", "hierarchy_level", "expected_exc"),
    [
        (
            "",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.INTERNAL_POLICY,
            TenantIsolationViolationError,
        ),
        (
            "   ",
            SourceType.PUBLIC_LAW,
            HierarchyLevel.EU_REGULATION,
            TenantIsolationViolationError,
        ),
        (
            "acme-corp",
            SourceType.PUBLIC_LAW,
            HierarchyLevel.EU_REGULATION,
            TenantIsolationViolationError,
        ),
        (
            "GLOBAL",
            SourceType.PUBLIC_LAW,
            HierarchyLevel.EU_REGULATION,
            TenantIsolationViolationError,
        ),
        (
            "global",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.INTERNAL_POLICY,
            TenantIsolationViolationError,
        ),
        (
            "GLOBAL",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.INTERNAL_POLICY,
            TenantIsolationViolationError,
        ),
        (
            "global",
            SourceType.PUBLIC_LAW,
            HierarchyLevel.INTERNAL_POLICY,
            InvalidNormativeChunkError,
        ),
        (
            "acme-corp",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.EU_REGULATION,
            InvalidNormativeChunkError,
        ),
        (
            "acme-corp",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.NATIONAL_LAW,
            InvalidNormativeChunkError,
        ),
        (
            "acme-corp",
            SourceType.INTERNAL_POLICY,
            HierarchyLevel.OFFICIAL_GUIDELINE,
            InvalidNormativeChunkError,
        ),
    ],
)
def test_tenant_source_and_hierarchy_coupling(
    tenant_id: str,
    source_type: SourceType,
    hierarchy_level: HierarchyLevel,
    expected_exc: type[Exception],
) -> None:
    """Enforce strict tenant_id, source_type, and hierarchy_level coupling."""
    with pytest.raises(expected_exc):
        NormativeChunk(
            tenant_id=tenant_id,
            source_type=source_type,
            hierarchy_level=hierarchy_level,
            norm_name="Test Norm",
            article_ref="Art. 1",
            valid_from=date(2026, 1, 1),
            content="Normative requirement.",
        )


@pytest.mark.parametrize("field_name", ["norm_name", "article_ref", "content"])
def test_blank_required_text_fields_raise_invalid_chunk_error(field_name: str) -> None:
    """Reject blank strings in norm_name, article_ref, and content."""
    kwargs: dict[str, object] = {
        "tenant_id": "global",
        "source_type": SourceType.PUBLIC_LAW,
        "hierarchy_level": HierarchyLevel.EU_REGULATION,
        "norm_name": "GDPR",
        "article_ref": "Art. 5",
        "valid_from": date(2018, 5, 25),
        "content": "Lawfulness, fairness and transparency.",
    }
    kwargs[field_name] = "   "
    with pytest.raises(InvalidNormativeChunkError):
        NormativeChunk(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_embedding",
    [
        [],
        [0.1] * 767,
        [0.1] * 769,
        [float("nan")] + [0.1] * 767,
        [float("inf")] + [0.1] * 767,
        [float("-inf")] + [0.1] * 767,
        [True] + [0.1] * 767,
    ],
)
def test_invalid_embedding_raises_embedding_dimension_error(bad_embedding: list[object]) -> None:
    """Reject wrong length, non-finite floats, and bool elements in embeddings."""
    with pytest.raises(EmbeddingDimensionError):
        NormativeChunk(
            tenant_id="global",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            norm_name="EU AI Act",
            article_ref="Art. 5",
            valid_from=date(2025, 2, 2),
            content="Prohibited AI practices.",
            embedding=bad_embedding,  # type: ignore[arg-type]
        )


def test_temporal_validity_bounds_and_is_active_on() -> None:
    """Reject valid_until < valid_from and enforce inclusive boundary checks."""
    with pytest.raises(TemporalValidityError):
        NormativeChunk(
            tenant_id="global",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            norm_name="EU AI Act",
            article_ref="Art. 6",
            valid_from=date(2026, 8, 2),
            valid_until=date(2026, 8, 1),
            content="Classification rules.",
        )

    bounded = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2025, 2, 2),
        valid_until=date(2026, 8, 1),
        content="Initial phase.",
    )
    assert bounded.is_active_on(date(2025, 2, 1)) is False
    assert bounded.is_active_on(date(2025, 2, 2)) is True
    assert bounded.is_active_on(date(2026, 5, 1)) is True
    assert bounded.is_active_on(date(2026, 8, 1)) is True
    assert bounded.is_active_on(date(2026, 8, 2)) is False

    open_ended = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 6",
        valid_from=date(2026, 8, 2),
        valid_until=None,
        content="Full enforcement.",
    )
    assert open_ended.is_active_on(date(2026, 8, 1)) is False
    assert open_ended.is_active_on(date(2026, 8, 2)) is True
    assert open_ended.is_active_on(date(2030, 1, 1)) is True


def test_normative_chunk_is_frozen_and_forbids_extra_fields() -> None:
    """Verify frozen immutability and extra='forbid'."""
    chunk = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 50",
        valid_from=date(2026, 8, 2),
        content="Transparency obligations.",
    )
    with pytest.raises(ValidationError):
        chunk.content = "mutated"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        NormativeChunk(
            tenant_id="global",
            source_type=SourceType.PUBLIC_LAW,
            hierarchy_level=HierarchyLevel.EU_REGULATION,
            norm_name="EU AI Act",
            article_ref="Art. 50",
            valid_from=date(2026, 8, 2),
            content="Transparency obligations.",
            unexpected_field="nope",  # type: ignore[call-arg]
        )


def test_normative_chunk_canonicalizes_refs_and_preserves_provenance() -> None:
    """Canonicalize article_ref/cross_references, strip self_ref, and validate provenance."""
    chunk = NormativeChunk(
        tenant_id="global",
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Article 5.1.a",
        valid_from=date(2025, 2, 2),
        cross_references=["Anexo III", "Art. 5(1)(a)", "Artículo 6 (2)", "annex iii"],
        source_document="  data/legal_corpus/public/eu_ai_act_2024_1689.yaml  ",
        section_path="  Chapter II > Prohibited AI Practices  ",
        content="Prohibited AI practices.",
    )
    assert chunk.article_ref == "Art. 5(1)(a)"
    assert chunk.cross_references == ["Annex III", "Art. 6(2)"]
    assert chunk.source_document == "data/legal_corpus/public/eu_ai_act_2024_1689.yaml"
    assert chunk.section_path == "Chapter II > Prohibited AI Practices"


@pytest.mark.parametrize("field_name", ["source_document", "section_path"])
def test_normative_chunk_rejects_blank_or_non_string_provenance(field_name: str) -> None:
    """Reject blank or non-string optional provenance fields when provided."""
    for bad_value in ("   ", 123):
        kwargs: dict[str, object] = {
            "tenant_id": "global",
            "source_type": SourceType.PUBLIC_LAW,
            "hierarchy_level": HierarchyLevel.EU_REGULATION,
            "norm_name": "EU AI Act",
            "article_ref": "Art. 5",
            "valid_from": date(2025, 2, 2),
            "content": "Prohibited AI practices.",
            field_name: bad_value,
        }
        with pytest.raises(InvalidNormativeChunkError):
            NormativeChunk(**kwargs)  # type: ignore[arg-type]
