"""Application DTOs for compliance artifact export and regulatory lookup."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from domain.entities.artifacts import NormativeQueryResultItem
from domain.entities.audit import AuditReport, validate_tenant_id
from domain.exceptions import ArtifactExportError, InvalidQueryError


class GenerateComplianceArtifactsRequest(BaseModel):
    """Input contract for stateless compliance artifact generation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    audit_report: AuditReport
    include_sarif: bool = True
    include_model_card: bool = False
    include_transparency_notice: bool = False
    include_pr_summary: bool = False
    tool_version: str = "0.1.0"

    @model_validator(mode="after")
    def _require_at_least_one_artifact(self) -> GenerateComplianceArtifactsRequest:
        if not any(
            (
                self.include_sarif,
                self.include_model_card,
                self.include_transparency_notice,
                self.include_pr_summary,
            )
        ):
            raise ArtifactExportError("At least one compliance artifact format must be requested.")
        return self


class QueryNormativeCorpusRequest(BaseModel):
    """Input contract for read-only temporal multi-tenant regulatory lookup."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    query: str = Field(min_length=1, max_length=4000)
    as_of_date: date | None = None
    limit: int = Field(default=5, ge=1, le=20)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant(cls, value: object) -> str:
        return validate_tenant_id(value)

    @field_validator("query", mode="before")
    @classmethod
    def _strip_query(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise InvalidQueryError("query must be a non-empty string.")
        return value.strip()


class QueryNormativeCorpusResponse(BaseModel):
    """Read-only regulatory lookup result enforcing tenant and temporal bounds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    as_of_date: date
    total_returned: int = Field(ge=0)
    items: list[NormativeQueryResultItem] = Field(default_factory=list)
