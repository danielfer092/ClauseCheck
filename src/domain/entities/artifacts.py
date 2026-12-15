"""Pure domain DTOs and value objects for compliance artifacts and regulatory lookup."""

from __future__ import annotations

from datetime import date
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from domain.entities.audit import GroundingStatus
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, SourceType

ComplianceArtifactFormat = Literal[
    "sarif",
    "model_card",
    "transparency_notice",
    "pr_summary",
]

RiskGateThreshold = Literal["UNACCEPTABLE", "HIGH", "LIMITED", "NONE"]


class ComplianceArtifactBundle(BaseModel):
    """Stateless structured bundle of deterministic compliance artifacts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_name: str
    audit_date: date
    overall_risk_level: RiskLevel
    grounding_status: GroundingStatus
    needs_human_review: bool
    verified_findings_count: int = Field(ge=0)
    sarif_report: dict[str, Any] | None = None
    model_card_markdown: str | None = None
    transparency_notice_markdown: str | None = None
    pr_summary_markdown: str | None = None


class NormativeQueryResultItem(BaseModel):
    """Sanitized read-only normative clause returned by temporal hybrid lookup."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: UUID
    norm_name: str
    article_ref: str
    source_type: SourceType
    hierarchy_level: HierarchyLevel
    valid_from: date
    valid_until: date | None = None
    cross_references: list[str] = Field(default_factory=list)
    excerpt: str = Field(min_length=1, max_length=1200)
