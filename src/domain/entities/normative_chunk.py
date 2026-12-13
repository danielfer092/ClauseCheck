"""NormativeChunk domain entity, enums, and temporal/tenant invariants."""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import date
from enum import IntEnum, StrEnum
from typing import Final
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from domain.exceptions import (
    EmbeddingDimensionError,
    InvalidNormativeChunkError,
    TemporalValidityError,
    TenantIsolationViolationError,
)
from domain.services.reference_canonicalizer import (
    canonicalize_article_ref,
    canonicalize_cross_references,
)

GLOBAL_TENANT_ID: Final[str] = "global"
EMBEDDING_DIMENSION: Final[int] = 768


class SourceType(StrEnum):
    """Origin classification of a normative rule chunk."""

    PUBLIC_LAW = "public_law"
    INTERNAL_POLICY = "internal_policy"


class HierarchyLevel(IntEnum):
    """Normative authority precedence (1 = highest, 4 = lowest)."""

    EU_REGULATION = 1
    NATIONAL_LAW = 2
    OFFICIAL_GUIDELINE = 3
    INTERNAL_POLICY = 4


_PUBLIC_LAW_LEVELS: Final[frozenset[HierarchyLevel]] = frozenset(
    {
        HierarchyLevel.EU_REGULATION,
        HierarchyLevel.NATIONAL_LAW,
        HierarchyLevel.OFFICIAL_GUIDELINE,
    }
)


def _require_non_empty(value: str, field_name: str, exc_cls: type[Exception]) -> str:
    stripped = value.strip()
    if not stripped:
        raise exc_cls(f"{field_name} must be a non-empty string.")
    return stripped


def validate_embedding_vector(value: object) -> list[float]:
    """Validate and normalize a 768-dimensional finite float vector."""
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise EmbeddingDimensionError("Embedding must be a sequence of 768 finite floats.")
    if len(value) != EMBEDDING_DIMENSION:
        raise EmbeddingDimensionError(
            f"Embedding must have exact dimension {EMBEDDING_DIMENSION}, got {len(value)}."
        )

    normalized: list[float] = []
    for index, element in enumerate(value):
        if isinstance(element, bool) or not isinstance(element, (int, float)):
            raise EmbeddingDimensionError(
                f"Embedding element at index {index} must be a finite int or float."
            )
        numeric = float(element)
        if not math.isfinite(numeric):
            raise EmbeddingDimensionError(
                f"Embedding element at index {index} must be finite."
            )
        normalized.append(numeric)
    return normalized


class NormativeChunk(BaseModel):
    """Atomic, temporally bounded, multi-tenant normative rule unit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    tenant_id: str
    source_type: SourceType
    hierarchy_level: HierarchyLevel
    norm_name: str
    article_ref: str
    valid_from: date
    valid_until: date | None = None
    cross_references: list[str] = Field(default_factory=list)
    source_document: str | None = None
    section_path: str | None = None
    content: str
    embedding: list[float] | None = None

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant_id(cls, value: object) -> str:
        if not isinstance(value, str):
            raise TenantIsolationViolationError("tenant_id must be a string.")
        return _require_non_empty(value, "tenant_id", TenantIsolationViolationError)

    @field_validator("article_ref", mode="before")
    @classmethod
    def _validate_article_ref(cls, value: object) -> str:
        return canonicalize_article_ref(value)  # type: ignore[arg-type]

    @field_validator("norm_name", "content", mode="before")
    @classmethod
    def _validate_required_text(cls, value: object, info: object) -> str:
        field_name = getattr(info, "field_name", "field")
        if not isinstance(value, str):
            raise InvalidNormativeChunkError(f"{field_name} must be a string.")
        return _require_non_empty(value, field_name, InvalidNormativeChunkError)

    @field_validator("source_document", "section_path", mode="before")
    @classmethod
    def _validate_optional_provenance(cls, value: object, info: object) -> str | None:
        if value is None:
            return None
        field_name = getattr(info, "field_name", "field")
        if not isinstance(value, str):
            raise InvalidNormativeChunkError(f"{field_name} must be a string.")
        return _require_non_empty(value, field_name, InvalidNormativeChunkError)

    @field_validator("cross_references", mode="before")
    @classmethod
    def _normalize_cross_references(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
            raise InvalidNormativeChunkError("cross_references must be a sequence of strings.")
        return canonicalize_cross_references(value)

    @field_validator("embedding", mode="before")
    @classmethod
    def _validate_embedding(cls, value: object) -> list[float] | None:
        if value is None:
            return None
        return validate_embedding_vector(value)

    @model_validator(mode="after")
    def _validate_cross_field_invariants(self) -> NormativeChunk:
        if self.cross_references:
            filtered = [ref for ref in self.cross_references if ref != self.article_ref]
            if len(filtered) != len(self.cross_references):
                object.__setattr__(self, "cross_references", filtered)

        if self.valid_until is not None and self.valid_until < self.valid_from:
            raise TemporalValidityError(
                f"valid_until ({self.valid_until}) cannot precede valid_from ({self.valid_from})."
            )

        if self.source_type == SourceType.PUBLIC_LAW:
            if self.tenant_id != GLOBAL_TENANT_ID:
                raise TenantIsolationViolationError(
                    f"public_law chunks must use tenant_id={GLOBAL_TENANT_ID!r}, "
                    f"got {self.tenant_id!r}."
                )
            if self.hierarchy_level not in _PUBLIC_LAW_LEVELS:
                raise InvalidNormativeChunkError(
                    "public_law chunks must use hierarchy_level 1, 2, or 3."
                )
        elif self.source_type == SourceType.INTERNAL_POLICY:
            if self.tenant_id.lower() == GLOBAL_TENANT_ID:
                raise TenantIsolationViolationError(
                    "internal_policy chunks cannot use reserved tenant_id 'global'."
                )
            if self.hierarchy_level != HierarchyLevel.INTERNAL_POLICY:
                raise InvalidNormativeChunkError(
                    "internal_policy chunks must use hierarchy_level 4."
                )

        return self

    def is_active_on(self, as_of: date) -> bool:
        """Return True if this normative chunk is active on `as_of` (inclusive bounds)."""
        if as_of < self.valid_from:
            return False
        return self.valid_until is None or as_of <= self.valid_until
