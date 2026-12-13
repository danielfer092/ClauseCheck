"""Domain models representing parsed structured legal documents prior to embedding."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.exceptions import (
    InvalidNormativeChunkError,
    LegalDocumentParseError,
    TemporalValidityError,
)
from domain.services.reference_canonicalizer import (
    canonicalize_article_ref,
    canonicalize_cross_references,
)

_PUBLIC_LAW_LEVELS: frozenset[HierarchyLevel] = frozenset(
    {
        HierarchyLevel.EU_REGULATION,
        HierarchyLevel.NATIONAL_LAW,
        HierarchyLevel.OFFICIAL_GUIDELINE,
    }
)


def _require_stripped_text(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise InvalidNormativeChunkError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise InvalidNormativeChunkError(f"{field_name} must be a non-empty string.")
    return stripped


class ParsedClauseDraft(BaseModel):
    """Unembedded parsed regulatory clause with canonicalized references and section provenance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    article_ref: str
    content: str
    valid_from: date
    valid_until: date | None = None
    cross_references: list[str] = Field(default_factory=list)
    section_path: str | None = None

    @field_validator("article_ref", mode="before")
    @classmethod
    def _validate_article_ref(cls, value: object) -> str:
        return canonicalize_article_ref(value)  # type: ignore[arg-type]

    @field_validator("content", mode="before")
    @classmethod
    def _validate_content(cls, value: object) -> str:
        return _require_stripped_text(value, "content")

    @field_validator("section_path", mode="before")
    @classmethod
    def _validate_section_path(cls, value: object) -> str | None:
        if value is None:
            return None
        return _require_stripped_text(value, "section_path")

    @field_validator("cross_references", mode="before")
    @classmethod
    def _validate_cross_references(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
            raise InvalidNormativeChunkError("cross_references must be a sequence of strings.")
        return canonicalize_cross_references(value)

    @model_validator(mode="after")
    def _validate_invariants(self) -> ParsedClauseDraft:
        if self.cross_references:
            filtered = [ref for ref in self.cross_references if ref != self.article_ref]
            if len(filtered) != len(self.cross_references):
                object.__setattr__(self, "cross_references", filtered)
        if self.valid_until is not None and self.valid_until < self.valid_from:
            raise TemporalValidityError(
                f"valid_until ({self.valid_until}) cannot precede valid_from ({self.valid_from})."
            )
        return self


class ParsedLegalDocument(BaseModel):
    """Structured regulatory document containing validated, non-duplicate clause drafts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_document: str
    norm_name: str
    source_type: SourceType
    hierarchy_level: HierarchyLevel
    default_valid_from: date
    default_valid_until: date | None = None
    clauses: list[ParsedClauseDraft]

    @field_validator("source_document", "norm_name", mode="before")
    @classmethod
    def _validate_required_text(cls, value: object, info: object) -> str:
        field_name = getattr(info, "field_name", "field")
        return _require_stripped_text(value, field_name)

    @model_validator(mode="after")
    def _validate_document_invariants(self) -> ParsedLegalDocument:
        if (
            self.default_valid_until is not None
            and self.default_valid_until < self.default_valid_from
        ):
            raise TemporalValidityError(
                f"default_valid_until ({self.default_valid_until}) cannot precede "
                f"default_valid_from ({self.default_valid_from})."
            )

        if self.source_type == SourceType.PUBLIC_LAW:
            if self.hierarchy_level not in _PUBLIC_LAW_LEVELS:
                raise InvalidNormativeChunkError(
                    "public_law documents must use hierarchy_level 1, 2, or 3."
                )
        elif (
            self.source_type == SourceType.INTERNAL_POLICY
            and self.hierarchy_level != HierarchyLevel.INTERNAL_POLICY
        ):
            raise InvalidNormativeChunkError(
                "internal_policy documents must use hierarchy_level 4."
            )

        if not self.clauses:
            raise LegalDocumentParseError(
                f"Legal document {self.source_document!r} must contain at least one clause."
            )

        seen_keys: set[tuple[str, date]] = set()
        for clause in self.clauses:
            key = (clause.article_ref, clause.valid_from)
            if key in seen_keys:
                raise LegalDocumentParseError(
                    f"Duplicate clause version ({clause.article_ref}, {clause.valid_from}) "
                    f"in {self.source_document!r}."
                )
            seen_keys.add(key)

        return self
