"""AuditFinding domain entity and grounding invariants."""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from domain.exceptions import InvalidAuditFindingError, UnverifiedCitationError


class RiskLevel(StrEnum):
    """EU AI Act aligned risk classification levels."""

    UNACCEPTABLE = "UNACCEPTABLE"
    HIGH = "HIGH"
    LIMITED = "LIMITED"
    MINIMAL = "MINIMAL"


def _require_non_empty_text(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise InvalidAuditFindingError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise InvalidAuditFindingError(f"{field_name} must be a non-empty string.")
    return stripped


class AuditFinding(BaseModel):
    """Compliance audit finding anchored to source code and normative citations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    risk_level: RiskLevel
    source_file: str
    line_number: int | None = None
    evidence: str
    violated_clause_ref: str
    chunk_id: UUID | None = None
    version_date: date | None = None
    explanation: str
    required_artifact: str | None = None
    needs_human_review: bool = False
    citation_verified: bool = False

    @field_validator("source_file", "evidence", "violated_clause_ref", "explanation", mode="before")
    @classmethod
    def _validate_required_text(cls, value: object, info: object) -> str:
        field_name = getattr(info, "field_name", "field")
        return _require_non_empty_text(value, field_name)

    @field_validator("required_artifact", mode="before")
    @classmethod
    def _validate_optional_artifact(cls, value: object) -> str | None:
        if value is None:
            return None
        return _require_non_empty_text(value, "required_artifact")

    @field_validator("line_number", mode="before")
    @classmethod
    def _validate_line_number(cls, value: object) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise InvalidAuditFindingError("line_number must be an integer >= 1.")
        return value

    @model_validator(mode="after")
    def _validate_citation_grounding(self) -> AuditFinding:
        if self.citation_verified and (self.chunk_id is None or self.version_date is None):
            raise UnverifiedCitationError(
                "citation_verified=True requires both chunk_id and version_date."
            )
        return self
