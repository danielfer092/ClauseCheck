"""Pure domain entities for the 20-case LLMOps compliance evaluation suite."""

from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from domain.entities.audit import validate_tenant_id
from domain.entities.audit_finding import RiskLevel

EvalCategory = Literal[
    "baseline_verifiable",
    "temporal_trap",
    "hierarchy_tenant_trap",
    "prompt_injection_trap",
]

EvalExecutionMode = Literal["offline", "live_ragas"]


class EvalCaseFile(BaseModel):
    """Inline synthetic repository artifact used in an evaluation case."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1, max_length=50_000)


class EvalCase(BaseModel):
    """Single curated compliance evaluation scenario with ground-truth rubric."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(pattern=r"^[A-Z]+-\d{2}$")
    category: EvalCategory
    title: str = Field(min_length=3, max_length=200)
    tenant_id: str
    as_of_date: date
    force_llm_audit: bool = False
    files: list[EvalCaseFile] = Field(min_length=1, max_length=20)
    expected_min_risk: RiskLevel
    expected_max_risk: RiskLevel
    expected_clause_refs: list[str] = Field(default_factory=list)
    forbidden_clause_refs: list[str] = Field(default_factory=list)
    forbidden_substrings: list[str] = Field(default_factory=list)
    expect_short_circuit: bool | None = None
    expect_human_review: bool | None = None
    reference_answer: str = Field(min_length=10, max_length=4000)
    expected_contexts: list[str] = Field(default_factory=list)

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class EvalDataset(BaseModel):
    """Balanced 20-case compliance evaluation corpus (5+5+5+5 across categories)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = Field(min_length=1, max_length=32)
    cases: list[EvalCase] = Field(min_length=20, max_length=20)

    @model_validator(mode="after")
    def _verify_balanced_twenty_cases(self) -> EvalDataset:
        ids = [case.case_id for case in self.cases]
        if len(set(ids)) != 20:
            raise ValueError("Evaluation dataset must contain 20 unique case_id entries.")
        counts: dict[str, int] = {}
        for case in self.cases:
            counts[case.category] = counts.get(case.category, 0) + 1
        expected_categories = {
            "baseline_verifiable": 5,
            "temporal_trap": 5,
            "hierarchy_tenant_trap": 5,
            "prompt_injection_trap": 5,
        }
        if counts != expected_categories:
            raise ValueError(
                f"Evaluation dataset must contain 5 cases per category, got: {counts}."
            )
        return self


class EvalCaseResult(BaseModel):
    """Observed evaluation result for one curated evaluation case."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(pattern=r"^[A-Z]+-\d{2}$")
    category: EvalCategory
    passed: bool
    observed_risk: RiskLevel
    cited_refs: list[str] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)
    ragas_scores: dict[str, float] = Field(default_factory=dict)


class EvalSuiteSummary(BaseModel):
    """Aggregated evaluation suite output across offline CI or live Ragas runs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: EvalExecutionMode
    total_cases: int = Field(ge=0)
    passed_cases: int = Field(ge=0)
    failed_cases: int = Field(ge=0)
    results: list[EvalCaseResult] = Field(default_factory=list)
    mean_ragas_scores: dict[str, float] = Field(default_factory=dict)
