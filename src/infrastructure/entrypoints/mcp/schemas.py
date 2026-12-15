"""Pydantic v2 structured output schemas for ClauseCheck MCP tools."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ArtifactBundleOutput(BaseModel):
    """Structured compliance artifact output returned statelessly over MCP."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_name: str
    audit_date: str
    overall_risk_level: str
    grounding_status: str
    needs_human_review: bool
    verified_findings_count: int = Field(ge=0)
    sarif_report: dict[str, Any] | None = None
    model_card_markdown: str | None = None
    transparency_notice_markdown: str | None = None
    pr_summary_markdown: str | None = None
    written_files: list[str] = Field(default_factory=list)


class AuditSnapshotToolOutput(BaseModel):
    """Structured output for audit_repository_snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: str
    repository_name: str
    short_circuited: bool
    overall_risk_level: str
    grounding_status: str
    needs_human_review: bool
    verified_findings_count: int = Field(ge=0)
    rejected_findings_count: int = Field(ge=0)
    audit_report: dict[str, Any]
    artifacts: ArtifactBundleOutput | None = None


class PrefilterSnapshotToolOutput(BaseModel):
    """Structured output for prefilter_repository_snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_root_name: str
    scanned_python_files: int = Field(ge=0)
    requires_llm_audit: bool
    needs_human_review: bool
    escalation_reasons: list[str] = Field(default_factory=list)
    candidate_regulatory_tags: list[str] = Field(default_factory=list)
    signal_count: int = Field(ge=0)
    warning_count: int = Field(ge=0)
    prefilter_assessment: dict[str, Any]


class QueryRegulationsToolOutput(BaseModel):
    """Structured output for read-only temporal query_regulations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    as_of_date: str
    total_returned: int = Field(ge=0)
    items: list[dict[str, Any]] = Field(default_factory=list)
