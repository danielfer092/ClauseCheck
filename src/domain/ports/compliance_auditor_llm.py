"""Domain port interface for structured provider-agnostic compliance auditing LLMs."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Protocol, runtime_checkable

from domain.entities.audit import AuditLLMOutput, GuardrailedPromptPayload
from domain.entities.normative_chunk import NormativeChunk
from domain.entities.prefilter import PrefilterSignal


@runtime_checkable
class ComplianceAuditorLLM(Protocol):
    """Asynchronous provider-agnostic LLM interface returning structured candidate findings."""

    async def audit_compliance(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        signals: Sequence[PrefilterSignal],
        candidate_regulatory_tags: Sequence[str],
        retrieved_chunks: Sequence[NormativeChunk],
        guardrailed_payload: GuardrailedPromptPayload,
        correction_feedback: Sequence[str] = (),
    ) -> AuditLLMOutput:
        """Evaluate code signals against active normative chunks and emit candidate findings."""
        ...
