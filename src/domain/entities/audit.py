"""Immutable Sprint 3 domain entities for compliance auditing and fail-closed verification."""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from typing import Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import (
    InvalidQueryError,
    TenantIsolationViolationError,
    UnverifiedCitationError,
)

TENANT_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_PATH_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_ENV_TEMPLATE_NAMES: Final[frozenset[str]] = frozenset(
    {".env.example", ".env.template", ".env.sample"}
)
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z]:")


def validate_tenant_id(value: object) -> str:
    """Validate trimmed tenant_id against strict zero-trust allowlist ^[a-zA-Z0-9_-]{1,64}$."""
    if not isinstance(value, str):
        raise TenantIsolationViolationError("tenant_id must be a string.")
    cleaned = value.strip()
    if not TENANT_ID_PATTERN.fullmatch(cleaned):
        raise TenantIsolationViolationError(
            "tenant_id must match ^[a-zA-Z0-9_-]{1,64}$ after trimming."
        )
    return cleaned


class GroundingStatus(StrEnum):
    """Deterministic citation verification outcome for an AuditReport."""

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SHORT_CIRCUITED = "SHORT_CIRCUITED"


class InlineFileArtifact(BaseModel):
    """Bounded in-memory repository file supplied via API or test callers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    content: str

    @field_validator("path", mode="before")
    @classmethod
    def _validate_relative_posix_path(cls, value: object) -> str:
        if not isinstance(value, str):
            raise InvalidQueryError("Inline file path must be a string.")
        if _PATH_CONTROL_CHARS_RE.search(value):
            raise InvalidQueryError("Inline file path cannot contain control characters.")

        normalized = value.strip().replace("\\", "/")
        if not normalized:
            raise InvalidQueryError("Inline file path must be a non-empty relative path.")
        if normalized.startswith("/") or _WINDOWS_DRIVE_RE.match(normalized):
            raise InvalidQueryError("Inline file path must be relative, not absolute.")

        segments = [seg for seg in normalized.split("/") if seg not in ("", ".")]
        if not segments or any(seg == ".." for seg in segments):
            raise InvalidQueryError("Inline file path cannot contain parent traversal segments.")

        clean_path = "/".join(segments)
        filename = segments[-1].lower()
        if filename == ".env" or (
            filename.startswith(".env.") and filename not in _ENV_TEMPLATE_NAMES
        ):
            raise InvalidQueryError("Real .env files cannot be submitted in inline payloads.")

        return clean_path


class InlineRepositoryPayload(BaseModel):
    """In-memory repository snapshot payload for HTTP audits (zero host disk access)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_name: str = "inline-repository"
    files: list[InlineFileArtifact] = Field(min_length=1)


class CandidateFinding(BaseModel):
    """Structured finding candidate emitted by an LLM before deterministic verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    risk_level: RiskLevel
    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    evidence: str
    violated_clause_ref: str
    chunk_id: UUID
    version_date: date
    explanation: str
    required_artifact: str | None = None
    hierarchy_conflict_note: str | None = None


class AuditLLMOutput(BaseModel):
    """Top-level structured Pydantic v2 output contract from ComplianceAuditorLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    findings: list[CandidateFinding] = Field(default_factory=list)
    analysis_summary: str | None = None


class GuardrailedPromptPayload(BaseModel):
    """Nonce-delimited untrusted payload produced by PromptGuardrail."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    nonce: str
    wrapped_untrusted_context: str
    wrapped_scanned_code: str
    truncated_fields: list[str] = Field(default_factory=list)
    neutralized_breakout_count: int = Field(default=0, ge=0)


class RetrievedChunkProvenance(BaseModel):
    """Traceability metadata for normative chunks retrieved during an audit run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: UUID
    norm_name: str
    article_ref: str
    valid_from: date
    hierarchy_level: HierarchyLevel
    source_type: SourceType
    via_cross_reference: bool = False


class CitationVerificationOutcome(BaseModel):
    """Result of verifying LLM candidate findings against active retrieved chunks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verified_findings: list[AuditFinding] = Field(default_factory=list)
    rejected_reasons: list[str] = Field(default_factory=list)
    rejected_count: int = Field(default=0, ge=0)


class AuditReport(BaseModel):
    """Final immutable, fail-closed compliance audit report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: date
    repository_name: str
    short_circuited: bool
    overall_risk_level: RiskLevel
    grounding_status: GroundingStatus
    findings: list[AuditFinding] = Field(default_factory=list)
    needs_human_review: bool
    escalation_reasons: list[str] = Field(default_factory=list)
    rejected_findings_count: int = Field(default=0, ge=0)
    verification_warnings: list[str] = Field(default_factory=list)
    unresolved_cross_references: list[str] = Field(default_factory=list)
    retrieved_chunks_count: int = Field(default=0, ge=0)
    retrieved_provenance: list[RetrievedChunkProvenance] = Field(default_factory=list)
    citation_retry_attempts: int = Field(default=0, ge=0)
    prefilter_assessment: PrefilterAssessment

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant_id(cls, value: object) -> str:
        return validate_tenant_id(value)

    @model_validator(mode="after")
    def _enforce_fail_closed_citations(self) -> AuditReport:
        for finding in self.findings:
            if not finding.citation_verified:
                raise UnverifiedCitationError(
                    "AuditReport.findings cannot contain unverified findings."
                )
        return self
