"""LangGraph StateGraph implementation of the ClauseCheck AuditEngine port."""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import date
from typing import Any, TypedDict, cast
from uuid import UUID

from langgraph.graph import END, START, StateGraph

from domain.entities.audit import (
    AuditLLMOutput,
    AuditReport,
    CitationVerificationOutcome,
    GroundingStatus,
    GuardrailedPromptPayload,
    RetrievedChunkProvenance,
    validate_tenant_id,
)
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import NormativeChunk, SourceType
from domain.entities.prefilter import PrefilterAssessment, SignalCategory
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.normative_repository import NormativeRepository
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort, TelemetrySurface
from domain.services.audit_rules import (
    build_retrieval_queries,
    compute_overall_risk_level,
    validate_chunk_scope,
    verify_candidate_findings,
)
from domain.services.prompt_guardrail import build_guardrailed_payload
from domain.services.reference_canonicalizer import canonicalize_article_ref
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.noop import NoOpTelemetryAdapter


class AuditGraphState(TypedDict, total=False):
    """Typed state passed across LangGraph compliance audit nodes."""

    tenant_id: str
    audit_date: date
    surface: TelemetrySurface
    assessment: PrefilterAssessment
    code_excerpts: list[tuple[str, str]]
    force_llm_audit: bool
    queries: list[str]
    retrieved_chunks: list[NormativeChunk]
    xref_chunk_ids: list[UUID]
    unresolved_cross_references: list[str]
    guardrailed_payload: GuardrailedPromptPayload
    candidate_output: AuditLLMOutput | None
    verification_outcome: CitationVerificationOutcome | None
    correction_feedback: list[str]
    retry_count: int
    escalation_reasons: list[str]
    needs_human_review: bool
    short_circuited: bool
    grounding_status: GroundingStatus
    report: AuditReport


class LangGraphAuditEngine:
    """Stateful LangGraph compliance audit engine implementing AuditEngine."""

    def __init__(
        self,
        *,
        embedding_provider: EmbeddingProvider,
        normative_repository: NormativeRepository,
        auditor_llm: ComplianceAuditorLLM,
        max_queries: int = 5,
        hybrid_search_limit: int = 8,
        max_retrieved_chunks: int = 20,
        max_cross_ref_hops: int = 1,
        max_citation_retries: int = 2,
        max_untrusted_chars: int = 12_000,
        max_code_chars: int = 12_000,
        metrics: SecurityMetricsRegistry | None = None,
        telemetry: TelemetryPort | None = None,
    ) -> None:
        self._embedding_provider = embedding_provider
        self._normative_repository = normative_repository
        self._auditor_llm = auditor_llm
        self._max_queries = max_queries
        self._hybrid_search_limit = hybrid_search_limit
        self._max_retrieved_chunks = max_retrieved_chunks
        self._max_cross_ref_hops = max_cross_ref_hops
        self._max_citation_retries = max_citation_retries
        self._max_untrusted_chars = max_untrusted_chars
        self._max_code_chars = max_code_chars
        self._metrics = metrics
        self._telemetry: TelemetryPort = telemetry or NoOpTelemetryAdapter(metrics=metrics)
        self._compiled_graph = self._build_graph()

    def _build_graph(self) -> Any:
        builder: StateGraph[AuditGraphState] = StateGraph(AuditGraphState)
        builder.add_node("prefilter_gate", self._prefilter_gate)
        builder.add_node("finalize_short_circuit", self._finalize_short_circuit)
        builder.add_node("route_and_retrieve", self._route_and_retrieve)
        builder.add_node("resolve_cross_references", self._resolve_cross_references)
        builder.add_node("finalize_empty_retrieval", self._finalize_empty_retrieval)
        builder.add_node("apply_owasp_guardrail", self._apply_owasp_guardrail)
        builder.add_node("audit_with_llm", self._audit_with_llm)
        builder.add_node("verify_citations", self._verify_citations)
        builder.add_node("finalize_audit_report", self._finalize_audit_report)

        builder.add_edge(START, "prefilter_gate")
        builder.add_conditional_edges(
            "prefilter_gate",
            self._route_after_prefilter,
            {
                "short_circuit": "finalize_short_circuit",
                "retrieve": "route_and_retrieve",
            },
        )
        builder.add_edge("finalize_short_circuit", END)
        builder.add_edge("route_and_retrieve", "resolve_cross_references")
        builder.add_conditional_edges(
            "resolve_cross_references",
            self._route_after_retrieval,
            {
                "empty": "finalize_empty_retrieval",
                "guardrail": "apply_owasp_guardrail",
            },
        )
        builder.add_edge("finalize_empty_retrieval", END)
        builder.add_edge("apply_owasp_guardrail", "audit_with_llm")
        builder.add_edge("audit_with_llm", "verify_citations")
        builder.add_conditional_edges(
            "verify_citations",
            self._route_after_verification,
            {
                "retry": "audit_with_llm",
                "finalize": "finalize_audit_report",
            },
        )
        builder.add_edge("finalize_audit_report", END)
        return builder.compile()

    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
        surface: TelemetrySurface = "api",
    ) -> AuditReport:
        """Execute full compliance audit workflow and return a verified AuditReport."""
        clean_tenant = validate_tenant_id(tenant_id)
        initial_state: AuditGraphState = {
            "tenant_id": clean_tenant,
            "audit_date": audit_date,
            "surface": surface,
            "assessment": assessment,
            "code_excerpts": list(code_excerpts),
            "force_llm_audit": force_llm_audit,
            "queries": [],
            "retrieved_chunks": [],
            "xref_chunk_ids": [],
            "unresolved_cross_references": [],
            "correction_feedback": [],
            "retry_count": 0,
            "escalation_reasons": list(assessment.escalation_reasons),
            "needs_human_review": assessment.needs_human_review,
            "short_circuited": False,
        }
        started = time.perf_counter()
        callbacks = list(self._telemetry.get_llm_callbacks())
        invoke_config: dict[str, Any] = {"callbacks": callbacks} if callbacks else {}
        with self._telemetry.start_span(
            "clausecheck.audit.request",
            attributes={
                "surface": surface,
                "as_of_date": audit_date.isoformat(),
                "force_llm_audit": force_llm_audit,
            },
        ) as root_span:
            final_state = cast(
                AuditGraphState,
                await self._compiled_graph.ainvoke(
                    initial_state,
                    config=invoke_config if invoke_config else None,
                ),
            )
            report = final_state["report"]
            root_span.set_attribute("short_circuited", report.short_circuited)
            root_span.set_attribute("grounding_status", report.grounding_status.value)
        elapsed = max(0.0, time.perf_counter() - started)
        self._telemetry.record_audit_request(
            surface=surface,
            duration_seconds=elapsed,
            short_circuited=report.short_circuited,
            grounding_status=report.grounding_status.value,
        )
        return report

    async def _prefilter_gate(self, state: AuditGraphState) -> dict[str, object]:
        started = time.perf_counter()
        assessment = state["assessment"]
        force = state.get("force_llm_audit", False)
        should_short_circuit = not assessment.requires_llm_audit and not force
        duration_s = max(0.0, time.perf_counter() - started)
        with self._telemetry.start_span(
            "clausecheck.prefilter.scan",
            attributes={
                "file_count": assessment.scanned_python_files,
                "signal_count": len(assessment.signals),
                "shadow_ai_detected": any(
                    sig.category == SignalCategory.SHADOW_AI for sig in assessment.signals
                ),
                "warning_count": len(assessment.warnings),
                "duration_ms": round(duration_s * 1000.0, 3),
            },
        ):
            self._telemetry.record_stage_duration(stage="prefilter", duration_seconds=duration_s)
        return {
            "short_circuited": should_short_circuit,
            "needs_human_review": assessment.needs_human_review,
            "escalation_reasons": list(assessment.escalation_reasons),
        }

    def _route_after_prefilter(self, state: AuditGraphState) -> str:
        return "short_circuit" if state.get("short_circuited", False) else "retrieve"

    async def _finalize_short_circuit(self, state: AuditGraphState) -> dict[str, object]:
        assessment = state["assessment"]
        report = AuditReport(
            tenant_id=state["tenant_id"],
            audit_date=state["audit_date"],
            repository_name=assessment.repository_root_name,
            short_circuited=True,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=GroundingStatus.SHORT_CIRCUITED,
            findings=[],
            needs_human_review=assessment.needs_human_review,
            escalation_reasons=list(assessment.escalation_reasons),
            prefilter_assessment=assessment,
        )
        return {"grounding_status": GroundingStatus.SHORT_CIRCUITED, "report": report}

    async def _route_and_retrieve(self, state: AuditGraphState) -> dict[str, object]:
        started = time.perf_counter()
        tenant_id = state["tenant_id"]
        audit_date = state["audit_date"]
        assessment = state["assessment"]
        with self._telemetry.start_span("clausecheck.rag.retrieve") as span:
            queries = build_retrieval_queries(
                assessment,
                max_queries=self._max_queries,
                force_llm_audit=state.get("force_llm_audit", False),
            )

            per_query_hits: list[list[NormativeChunk]] = []
            all_hits: list[NormativeChunk] = []
            for query_text in queries:
                query_embedding = await self._embedding_provider.embed_query(query_text)
                hits = await self._normative_repository.hybrid_search(
                    tenant_id=tenant_id,
                    query_text=query_text,
                    query_embedding=query_embedding,
                    as_of_date=audit_date,
                    limit=self._hybrid_search_limit,
                )
                per_query_hits.append(hits)
                all_hits.extend(hits)

            # Defense-in-depth scope check over ALL returned hits before RRF truncation.
            scoped_all = validate_chunk_scope(all_hits, tenant_id=tenant_id, audit_date=audit_date)
            by_id: dict[UUID, NormativeChunk] = {chunk.id: chunk for chunk in scoped_all}

            rrf_scores: dict[UUID, float] = {}
            first_seen: dict[UUID, int] = {}
            seq_index = 0
            for hits in per_query_hits:
                seen_in_query: set[UUID] = set()
                for rank, chunk in enumerate(hits, start=1):
                    if chunk.id in seen_in_query:
                        continue
                    seen_in_query.add(chunk.id)
                    rrf_scores[chunk.id] = rrf_scores.get(chunk.id, 0.0) + (1.0 / (60 + rank))
                    if chunk.id not in first_seen:
                        first_seen[chunk.id] = seq_index
                        seq_index += 1

            rrf_ranked = sorted(
                by_id.values(),
                key=lambda c: (-rrf_scores.get(c.id, 0.0), first_seen.get(c.id, 0), str(c.id)),
            )
            top_rrf = rrf_ranked[: self._max_retrieved_chunks]
            ordered_top_rrf = validate_chunk_scope(
                top_rrf,
                tenant_id=tenant_id,
                audit_date=audit_date,
            )
            public_count = sum(
                1 for chunk in ordered_top_rrf if chunk.source_type == SourceType.PUBLIC_LAW
            )
            internal_count = len(ordered_top_rrf) - public_count
            span.set_attribute("query_count", len(queries))
            span.set_attribute("rrf_candidates", len(by_id))
            span.set_attribute("selected_chunks", len(ordered_top_rrf))
            span.set_attribute("public_law_count", public_count)
            span.set_attribute("internal_policy_count", internal_count)
        self._telemetry.record_stage_duration(
            stage="rag_retrieve",
            duration_seconds=max(0.0, time.perf_counter() - started),
        )
        return {
            "queries": queries,
            "retrieved_chunks": ordered_top_rrf,
        }

    async def _resolve_cross_references(self, state: AuditGraphState) -> dict[str, object]:
        started = time.perf_counter()
        tenant_id = state["tenant_id"]
        audit_date = state["audit_date"]
        chunks = list(state.get("retrieved_chunks", []))
        if not chunks or self._max_cross_ref_hops < 1:
            self._telemetry.record_stage_duration(
                stage="xref_resolve",
                duration_seconds=max(0.0, time.perf_counter() - started),
            )
            return {
                "retrieved_chunks": chunks,
                "xref_chunk_ids": [],
                "unresolved_cross_references": [],
            }

        visited_same_norm: set[tuple[str, str]] = {
            (chunk.norm_name, canonicalize_article_ref(chunk.article_ref)) for chunk in chunks
        }
        visited_public_refs: set[str] = set()
        known_ids: set[UUID] = {chunk.id for chunk in chunks}
        xref_ids: list[UUID] = []
        unresolved: list[str] = []
        seen_unresolved: set[str] = set()

        frontier = list(chunks)
        for _hop in range(self._max_cross_ref_hops):
            if len(chunks) >= self._max_retrieved_chunks or not frontier:
                break

            refs_by_norm: dict[str, list[str]] = {}
            for source_chunk in frontier:
                for raw_ref in source_chunk.cross_references:
                    canonical_ref = canonicalize_article_ref(raw_ref)
                    key = (source_chunk.norm_name, canonical_ref)
                    if key in visited_same_norm:
                        continue
                    visited_same_norm.add(key)
                    refs_by_norm.setdefault(source_chunk.norm_name, []).append(canonical_ref)

            if not refs_by_norm:
                break

            next_frontier: list[NormativeChunk] = []
            unmatched_for_public: list[tuple[str, str]] = []

            for norm_name, refs in refs_by_norm.items():
                deduped_refs = list(dict.fromkeys(refs))
                found_same_norm = await self._normative_repository.find_by_article_refs(
                    tenant_id=tenant_id,
                    norm_name=norm_name,
                    article_refs=deduped_refs,
                    as_of_date=audit_date,
                )
                scoped_same = validate_chunk_scope(
                    found_same_norm,
                    tenant_id=tenant_id,
                    audit_date=audit_date,
                )
                resolved_same_refs = {
                    canonicalize_article_ref(item.article_ref) for item in scoped_same
                }
                for item in scoped_same:
                    if item.id not in known_ids and len(chunks) < self._max_retrieved_chunks:
                        known_ids.add(item.id)
                        xref_ids.append(item.id)
                        chunks.append(item)
                        next_frontier.append(item)

                for ref in deduped_refs:
                    if ref not in resolved_same_refs:
                        unmatched_for_public.append((norm_name, ref))

            pending_public_refs = [
                ref for _norm, ref in unmatched_for_public if ref not in visited_public_refs
            ]
            deduped_public_refs = list(dict.fromkeys(pending_public_refs))
            resolved_public_refs: set[str] = set()

            if deduped_public_refs and len(chunks) < self._max_retrieved_chunks:
                visited_public_refs.update(deduped_public_refs)
                found_public = await self._normative_repository.find_public_law_by_article_refs(
                    article_refs=deduped_public_refs,
                    as_of_date=audit_date,
                )
                scoped_public = validate_chunk_scope(
                    found_public,
                    tenant_id=tenant_id,
                    audit_date=audit_date,
                )
                for item in scoped_public:
                    resolved_public_refs.add(canonicalize_article_ref(item.article_ref))
                    visited_same_norm.add(
                        (item.norm_name, canonicalize_article_ref(item.article_ref))
                    )
                    if item.id not in known_ids and len(chunks) < self._max_retrieved_chunks:
                        known_ids.add(item.id)
                        xref_ids.append(item.id)
                        chunks.append(item)
                        next_frontier.append(item)

            for source_norm, ref in unmatched_for_public:
                if ref not in resolved_public_refs:
                    label = f"{source_norm} -> {ref}"
                    if label not in seen_unresolved:
                        seen_unresolved.add(label)
                        unresolved.append(label)

            frontier = next_frontier

        ordered = validate_chunk_scope(chunks, tenant_id=tenant_id, audit_date=audit_date)
        self._telemetry.record_stage_duration(
            stage="xref_resolve",
            duration_seconds=max(0.0, time.perf_counter() - started),
        )
        return {
            "retrieved_chunks": ordered[: self._max_retrieved_chunks],
            "xref_chunk_ids": xref_ids,
            "unresolved_cross_references": unresolved,
        }

    def _route_after_retrieval(self, state: AuditGraphState) -> str:
        return "guardrail" if state.get("retrieved_chunks") else "empty"

    async def _finalize_empty_retrieval(self, state: AuditGraphState) -> dict[str, object]:
        assessment = state["assessment"]
        reasons = list(state.get("escalation_reasons", []))
        empty_reason = (
            f"No active normative chunks retrieved on {state['audit_date'].isoformat()} "
            "to ground an automated compliance verdict."
        )
        if empty_reason not in reasons:
            reasons.append(empty_reason)
        report = AuditReport(
            tenant_id=state["tenant_id"],
            audit_date=state["audit_date"],
            repository_name=assessment.repository_root_name,
            short_circuited=False,
            overall_risk_level=RiskLevel.MINIMAL,
            grounding_status=GroundingStatus.FAILED,
            findings=[],
            needs_human_review=True,
            escalation_reasons=reasons,
            unresolved_cross_references=list(state.get("unresolved_cross_references", [])),
            retrieved_chunks_count=0,
            retrieved_provenance=[],
            prefilter_assessment=assessment,
        )
        return {
            "needs_human_review": True,
            "grounding_status": GroundingStatus.FAILED,
            "report": report,
        }

    async def _apply_owasp_guardrail(self, state: AuditGraphState) -> dict[str, object]:
        assessment = state["assessment"]
        payload = build_guardrailed_payload(
            assessment.untrusted_context,
            code_excerpts=state.get("code_excerpts", []),
            signals=assessment.signals,
            candidate_regulatory_tags=assessment.candidate_regulatory_tags,
            max_untrusted_chars=self._max_untrusted_chars,
            max_code_chars=self._max_code_chars,
        )
        if payload.neutralized_breakout_count > 0:
            self._telemetry.record_security_event(
                event_type="prompt_injection",
                amount=payload.neutralized_breakout_count,
            )
            self._telemetry.emit_security_audit(
                SecurityAuditEvent(
                    event_type="security.app.prompt_injection",
                    severity="MEDIUM",
                    surface=state.get("surface", "api"),
                    target_resource="PromptGuardrail",
                    outcome="BLOCKED",
                    metadata={
                        "neutralized_breakout_count": payload.neutralized_breakout_count,
                    },
                )
            )
        return {"guardrailed_payload": payload}

    async def _audit_with_llm(self, state: AuditGraphState) -> dict[str, object]:
        started = time.perf_counter()
        assessment = state["assessment"]
        provider_name = str(getattr(self._auditor_llm, "provider_name", "unknown"))
        model_name = str(getattr(self._auditor_llm, "model_name", "unknown"))
        retry_count = state.get("retry_count", 0)
        with self._telemetry.start_span(
            "clausecheck.llm.audit",
            attributes={
                "provider": provider_name,
                "model": model_name,
                "retry_count": retry_count,
            },
        ) as span:
            output = await self._auditor_llm.audit_compliance(
                tenant_id=state["tenant_id"],
                audit_date=state["audit_date"],
                signals=assessment.signals,
                candidate_regulatory_tags=assessment.candidate_regulatory_tags,
                retrieved_chunks=state["retrieved_chunks"],
                guardrailed_payload=state["guardrailed_payload"],
                correction_feedback=state.get("correction_feedback", []),
            )
            usage = getattr(self._auditor_llm, "last_token_usage", None)
            if (
                isinstance(usage, tuple)
                and len(usage) == 2
                and isinstance(usage[0], int)
                and isinstance(usage[1], int)
            ):
                span.set_attribute("prompt_tokens", usage[0])
                span.set_attribute("completion_tokens", usage[1])
                self._telemetry.record_llm_usage(
                    provider=provider_name,
                    model=model_name,
                    input_tokens=usage[0],
                    output_tokens=usage[1],
                )
        self._telemetry.record_stage_duration(
            stage="llm_audit",
            duration_seconds=max(0.0, time.perf_counter() - started),
        )
        return {"candidate_output": output}

    async def _verify_citations(self, state: AuditGraphState) -> dict[str, object]:
        started = time.perf_counter()
        candidate_output = state.get("candidate_output") or AuditLLMOutput()
        with self._telemetry.start_span("clausecheck.grounding.verify") as span:
            outcome = verify_candidate_findings(
                candidate_output.findings,
                state["retrieved_chunks"],
                tenant_id=state["tenant_id"],
                audit_date=state["audit_date"],
                immutable_human_review=state["assessment"].needs_human_review,
            )
            current_retries = state.get("retry_count", 0)
            will_retry = outcome.rejected_count > 0 and current_retries < self._max_citation_retries
            if self._metrics is not None and will_retry:
                self._metrics.increment("citation_retries_total")
            span.set_attribute("candidate_count", len(candidate_output.findings))
            span.set_attribute("verified_count", len(outcome.verified_findings))
            span.set_attribute("quarantined_count", outcome.rejected_count)
            span.set_attribute("needs_human_review", state["assessment"].needs_human_review)
        self._telemetry.record_stage_duration(
            stage="citation_verify",
            duration_seconds=max(0.0, time.perf_counter() - started),
        )
        return {
            "verification_outcome": outcome,
            "correction_feedback": list(outcome.rejected_reasons) if will_retry else [],
            "retry_count": current_retries + 1 if will_retry else current_retries,
        }

    def _route_after_verification(self, state: AuditGraphState) -> str:
        if state.get("correction_feedback"):
            return "retry"
        return "finalize"

    async def _finalize_audit_report(self, state: AuditGraphState) -> dict[str, object]:
        assessment = state["assessment"]
        outcome = state.get("verification_outcome") or CitationVerificationOutcome()
        chunks = state.get("retrieved_chunks", [])
        xref_id_set = set(state.get("xref_chunk_ids", []))

        provenance = [
            RetrievedChunkProvenance(
                chunk_id=chunk.id,
                norm_name=chunk.norm_name,
                article_ref=chunk.article_ref,
                valid_from=chunk.valid_from,
                hierarchy_level=chunk.hierarchy_level,
                source_type=chunk.source_type,
                via_cross_reference=chunk.id in xref_id_set,
            )
            for chunk in chunks
        ]

        reasons = list(state.get("escalation_reasons", []))
        needs_review = bool(assessment.needs_human_review)
        warnings = list(outcome.rejected_reasons)

        if outcome.rejected_count > 0:
            self._telemetry.record_security_event(
                event_type="citation_quarantined",
                amount=outcome.rejected_count,
            )
            self._telemetry.emit_security_audit(
                SecurityAuditEvent(
                    event_type="security.app.citation_quarantined",
                    severity="HIGH",
                    surface=state.get("surface", "api"),
                    target_resource="CitationVerifier",
                    outcome="BLOCKED",
                    metadata={"rejected_count": outcome.rejected_count},
                )
            )
            needs_review = True
            grounding_status = (
                GroundingStatus.PARTIAL if outcome.verified_findings else GroundingStatus.FAILED
            )
            failure_reason = (
                "One or more candidate findings failed deterministic citation verification "
                "and were quarantined."
            )
            if failure_reason not in reasons:
                reasons.append(failure_reason)
        else:
            grounding_status = GroundingStatus.VERIFIED

        report = AuditReport(
            tenant_id=state["tenant_id"],
            audit_date=state["audit_date"],
            repository_name=assessment.repository_root_name,
            short_circuited=False,
            overall_risk_level=compute_overall_risk_level(outcome.verified_findings),
            grounding_status=grounding_status,
            findings=outcome.verified_findings,
            needs_human_review=needs_review,
            escalation_reasons=reasons,
            rejected_findings_count=outcome.rejected_count,
            verification_warnings=warnings,
            unresolved_cross_references=list(state.get("unresolved_cross_references", [])),
            retrieved_chunks_count=len(chunks),
            retrieved_provenance=provenance,
            citation_retry_attempts=state.get("retry_count", 0),
            prefilter_assessment=assessment,
        )
        return {
            "needs_human_review": needs_review,
            "grounding_status": grounding_status,
            "report": report,
        }
