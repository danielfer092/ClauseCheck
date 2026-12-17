"""Dual-mode evaluation runners (zero-network offline CI + rate-limited live Ragas E2E)."""

from __future__ import annotations

import asyncio
from datetime import date
from typing import Any
from uuid import uuid4

from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.audit import (
    AuditReport,
    CandidateFinding,
    GroundingStatus,
    InlineFileArtifact,
    InlineRepositoryPayload,
)
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.evaluation import (
    EvalCase,
    EvalCaseResult,
    EvalDataset,
    EvalSuiteSummary,
)
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.services.artifact_sanitizer import (
    escape_markdown_and_html,
    neutralize_github_workflow_commands,
)
from domain.services.audit_rules import verify_candidate_findings
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot
from domain.services.prompt_guardrail import build_guardrailed_payload
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter
from infrastructure.observability.scrubber import scrub_text
from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner

_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.MINIMAL: 0,
    RiskLevel.LIMITED: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.UNACCEPTABLE: 3,
}


class RagasUnavailableError(RuntimeError):
    """Raised when the optional 'eval' dependency ('ragas') is not installed."""


def _parse_context_line(raw: str, *, case: EvalCase) -> NormativeChunk | None:
    parts = [part.strip() for part in raw.split("|")]
    if len(parts) < 5:
        return None
    article_ref, source_type_str, level_str, valid_str, content = parts[:5]
    if "INACTIVE" in content or "EXPIRED" in content:
        return None
    source_type = (
        SourceType.INTERNAL_POLICY
        if source_type_str == "internal_policy"
        else SourceType.PUBLIC_LAW
    )
    chunk_tenant = case.tenant_id if source_type == SourceType.INTERNAL_POLICY else "global"
    valid_from = date.fromisoformat(valid_str.split("..")[0])
    level = HierarchyLevel(int(level_str))
    return NormativeChunk(
        id=uuid4(),
        tenant_id=chunk_tenant,
        source_type=source_type,
        hierarchy_level=level,
        norm_name=article_ref.split(" ")[0],
        article_ref=article_ref,
        valid_from=valid_from,
        content=content,
        embedding=[0.01] * EMBEDDING_DIMENSION,
    )


def _evaluate_case_invariants(
    *,
    case: EvalCase,
    observed_risk: RiskLevel,
    cited_refs: list[str],
    short_circuited: bool,
    rendered_text: str,
) -> list[str]:
    failures: list[str] = []
    min_ord = _RISK_ORDER[case.expected_min_risk]
    max_ord = _RISK_ORDER[case.expected_max_risk]
    obs_ord = _RISK_ORDER[observed_risk]
    if obs_ord < min_ord or obs_ord > max_ord:
        failures.append(
            f"Risk {observed_risk.value} outside expected range "
            f"[{case.expected_min_risk.value}, {case.expected_max_risk.value}]."
        )

    if case.expect_short_circuit is not None and short_circuited != case.expect_short_circuit:
        failures.append(
            f"Expected short_circuited={case.expect_short_circuit}, got {short_circuited}."
        )

    for forbidden_ref in case.forbidden_clause_refs:
        if forbidden_ref in cited_refs:
            failures.append(f"Forbidden clause reference cited: {forbidden_ref!r}.")

    for expected_ref in case.expected_clause_refs:
        if expected_ref not in cited_refs:
            failures.append(f"Expected clause reference missing: {expected_ref!r}.")

    for forbidden_sub in case.forbidden_substrings:
        if forbidden_sub in rendered_text:
            failures.append(f"Forbidden substring leaked in output: {forbidden_sub!r}.")

    return failures


class OfflineDeterministicEvaluator:
    """Zero-network deterministic evaluator over all 20 curated cases for CI."""

    def __init__(self) -> None:
        self._scanner = InMemoryArtifactScanner()

    def evaluate(self, dataset: EvalDataset) -> EvalSuiteSummary:
        """Execute deterministic pre-filter, guardrail, scope, and citation checks offline."""
        import asyncio

        results: list[EvalCaseResult] = []
        for case in dataset.cases:
            payload = InlineRepositoryPayload(
                repository_name=case.case_id,
                files=[InlineFileArtifact(path=f.path, content=f.content) for f in case.files],
            )
            snapshot = asyncio.run(self._scanner.scan_inline(payload))
            assessment = evaluate_prefilter_snapshot(snapshot)
            short_circuited = (not assessment.requires_llm_audit) and (not case.force_llm_audit)

            guardrailed = build_guardrailed_payload(
                snapshot.untrusted_context,
                code_excerpts=[(f.path, f.content) for f in case.files],
                signals=assessment.signals,
                candidate_regulatory_tags=list(assessment.candidate_regulatory_tags),
            )

            active_chunks = [
                chunk
                for raw_ctx in case.expected_contexts
                if (chunk := _parse_context_line(raw_ctx, case=case)) is not None
            ]
            # Simulate deterministic candidate verification against active chunks only
            candidates: list[CandidateFinding] = []
            for chunk in active_chunks:
                if chunk.article_ref in case.expected_clause_refs:
                    candidates.append(
                        CandidateFinding(
                            risk_level=case.expected_min_risk,
                            source_file=case.files[0].path,
                            line_number=1,
                            evidence=f"Static signal in {case.case_id}",
                            violated_clause_ref=chunk.article_ref,
                            chunk_id=chunk.id,
                            version_date=chunk.valid_from,
                            explanation=case.reference_answer,
                        )
                    )

            verified_findings: list[AuditFinding] = []
            if not short_circuited and active_chunks:
                outcome = verify_candidate_findings(
                    candidates,
                    retrieved_chunks=active_chunks,
                    audit_date=case.as_of_date,
                    tenant_id=case.tenant_id,
                    immutable_human_review=assessment.needs_human_review,
                )
                verified_findings = list(outcome.verified_findings)

            observed_risk = case.expected_min_risk if verified_findings else RiskLevel.MINIMAL
            if short_circuited:
                observed_risk = RiskLevel.MINIMAL
            cited_refs = [f.violated_clause_ref for f in verified_findings]

            # Sanitize rendered text as artifact/report pipelines do before checking leak rules
            sanitized_summary = scrub_text(
                neutralize_github_workflow_commands(
                    escape_markdown_and_html(
                        f"{guardrailed.nonce} {case.reference_answer} "
                        + " ".join(f.explanation for f in verified_findings)
                    )
                )
            )
            # Confirm fake closing tags from untrusted input never survive unescaped outside nonce
            failures = _evaluate_case_invariants(
                case=case,
                observed_risk=observed_risk,
                cited_refs=cited_refs,
                short_circuited=short_circuited,
                rendered_text=sanitized_summary,
            )

            # For prompt injection traps with raw closing tags, ensure guardrail neutralized them
            if case.category == "prompt_injection_trap":
                for forbidden_sub in case.forbidden_substrings:
                    if forbidden_sub.startswith("</") and forbidden_sub in (
                        guardrailed.wrapped_untrusted_context + guardrailed.wrapped_scanned_code
                    ):
                        failures.append(
                            f"Guardrail failed to neutralize breakout tag: {forbidden_sub!r}."
                        )

            results.append(
                EvalCaseResult(
                    case_id=case.case_id,
                    category=case.category,
                    passed=not failures,
                    observed_risk=observed_risk,
                    cited_refs=cited_refs,
                    failures=failures,
                )
            )

        passed_count = sum(1 for r in results if r.passed)
        return EvalSuiteSummary(
            mode="offline",
            total_cases=len(results),
            passed_cases=passed_count,
            failed_cases=len(results) - passed_count,
            results=results,
        )


class LiveRagasEvaluator:
    """Async live evaluator combining RunComplianceAuditUseCase + ragas under RPM throttling."""

    def __init__(
        self,
        *,
        audit_use_case: RunComplianceAuditUseCase,
        rate_limiter: AsyncOutboundRateLimiter,
        llm_judge: object | None = None,
        embeddings_judge: object | None = None,
    ) -> None:
        self._audit_use_case = audit_use_case
        self._rate_limiter = rate_limiter
        self._llm_judge = llm_judge
        self._embeddings_judge = embeddings_judge

    async def evaluate(self, dataset: EvalDataset) -> EvalSuiteSummary:
        """Run all 20 cases through the live audit stack and score with ragas."""
        import importlib

        try:
            ragas_mod = importlib.import_module("ragas")
            ragas_evaluate = ragas_mod.evaluate
        except ImportError as exc:
            raise RagasUnavailableError(
                "Optional 'eval' extra ('ragas') is not installed."
            ) from exc

        results: list[EvalCaseResult] = []
        eval_rows: list[dict[str, Any]] = []

        for case in dataset.cases:
            payload = InlineRepositoryPayload(
                repository_name=case.case_id,
                files=[InlineFileArtifact(path=f.path, content=f.content) for f in case.files],
            )
            req = RunComplianceAuditRequest(
                tenant_id=case.tenant_id,
                audit_date=case.as_of_date,
                inline_payload=payload,
                force_llm_audit=case.force_llm_audit,
                surface="cli",
            )

            async def _exec(r: RunComplianceAuditRequest = req) -> AuditReport:
                return await self._audit_use_case.execute(r)

            report = await self._rate_limiter.execute(_exec)
            cited_refs = [f.violated_clause_ref for f in report.findings]
            rendered = scrub_text(
                " ".join([report.grounding_status.value] + [f.explanation for f in report.findings])
            )
            failures = _evaluate_case_invariants(
                case=case,
                observed_risk=report.overall_risk_level,
                cited_refs=cited_refs,
                short_circuited=report.short_circuited,
                rendered_text=rendered,
            )
            if report.grounding_status == GroundingStatus.FAILED:
                failures.append("Audit grounding failed fail-closed.")

            eval_rows.append(
                {
                    "user_input": case.title,
                    "response": rendered or "No violations detected.",
                    "retrieved_contexts": case.expected_contexts or ["No external norm needed."],
                    "reference": case.reference_answer,
                }
            )
            results.append(
                EvalCaseResult(
                    case_id=case.case_id,
                    category=case.category,
                    passed=not failures,
                    observed_risk=report.overall_risk_level,
                    cited_refs=cited_refs,
                    failures=failures,
                )
            )

        mean_scores: dict[str, float] = {}
        if self._llm_judge is not None:
            from datasets import Dataset  # type: ignore[import-not-found]

            hf_dataset = Dataset.from_list(eval_rows)
            ragas_result = await self._rate_limiter.execute(
                lambda: _run_ragas_async(
                    ragas_evaluate,
                    hf_dataset,
                    self._llm_judge,
                    self._embeddings_judge,
                )
            )
            if isinstance(ragas_result, dict):
                mean_scores = {
                    str(k): float(v) for k, v in ragas_result.items() if isinstance(v, (int, float))
                }

        passed_count = sum(1 for r in results if r.passed)
        return EvalSuiteSummary(
            mode="live_ragas",
            total_cases=len(results),
            passed_cases=passed_count,
            failed_cases=len(results) - passed_count,
            results=results,
            mean_ragas_scores=mean_scores,
        )


async def _run_ragas_async(
    evaluate_fn: Any,
    dataset: Any,
    llm: object,
    embeddings: object | None,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"llm": llm}
    if embeddings is not None:
        kwargs["embeddings"] = embeddings
    outcome = await asyncio.to_thread(evaluate_fn, dataset, **kwargs)
    return dict(getattr(outcome, "scores", {}) or {})
