"""Strict Pydantic v2 schemas for the ClauseCheck FastAPI REST API."""

from __future__ import annotations

import re
from datetime import date
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from domain.entities.audit import InlineRepositoryPayload, validate_tenant_id
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import InvalidQueryError

_PATH_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


class HealthResponse(BaseModel):
    """Liveness/readiness response containing zero credentials or internal configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["ok"] = "ok"
    service: str = "clausecheck-audit-api"
    version: str = "0.1.0"


class AuditHttpRequest(BaseModel):
    """Strict audit request contract forbidding arbitrary server filesystem paths."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: date | None = None
    tenant_approved_providers: list[str] | None = None
    prefilter_assessment: PrefilterAssessment | None = None
    inline_payload: InlineRepositoryPayload | None = None
    force_llm_audit: bool = False

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant_id(cls, value: object) -> str:
        return validate_tenant_id(value)

    @model_validator(mode="after")
    def _validate_single_input_source(self) -> AuditHttpRequest:
        provided = sum(
            item is not None for item in (self.prefilter_assessment, self.inline_payload)
        )
        if provided != 1:
            raise InvalidQueryError(
                "Exactly one of prefilter_assessment or inline_payload must be provided."
            )
        if self.prefilter_assessment is not None:
            candidate_paths = [
                self.prefilter_assessment.repository_root_name,
                *(sig.source_file for sig in self.prefilter_assessment.signals),
                *(warn.source_file for warn in self.prefilter_assessment.warnings),
                *(
                    doc.source_file
                    for doc in self.prefilter_assessment.untrusted_context.module_docstrings
                ),
            ]
            if any(_PATH_CONTROL_CHARS_RE.search(path) for path in candidate_paths):
                raise InvalidQueryError("Assessment file paths cannot contain control characters.")
        return self


class ErrorResponse(BaseModel):
    """Sanitized API error payload with zero stack traces or secret values."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    error_code: str
    detail: str
