"""Application DTOs for compliance audit orchestration."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from domain.entities.audit import InlineRepositoryPayload, validate_tenant_id
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import AuditEngineError
from domain.ports.telemetry import TelemetrySurface


class RunComplianceAuditRequest(BaseModel):
    """Input parameters for executing a grounded compliance audit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: date | None = None
    tenant_approved_providers: list[str] | None = None
    prefilter_assessment: PrefilterAssessment | None = None
    inline_payload: InlineRepositoryPayload | None = None
    repository_path: str | None = None
    force_llm_audit: bool = False
    surface: TelemetrySurface = "api"

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant_id(cls, value: object) -> str:
        return validate_tenant_id(value)

    @model_validator(mode="after")
    def _validate_single_input_source(self) -> RunComplianceAuditRequest:
        provided = sum(
            item is not None
            for item in (
                self.prefilter_assessment,
                self.inline_payload,
                self.repository_path,
            )
        )
        if provided != 1:
            raise AuditEngineError(
                "Exactly one of prefilter_assessment, inline_payload, or repository_path "
                "must be provided."
            )
        if self.repository_path is not None and not self.repository_path.strip():
            raise AuditEngineError("repository_path must be a non-empty string when provided.")
        return self
