"""Domain port interface for the compliance audit orchestration engine."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Protocol, runtime_checkable

from domain.entities.audit import AuditReport
from domain.entities.prefilter import PrefilterAssessment
from domain.ports.telemetry import TelemetrySurface


@runtime_checkable
class AuditEngine(Protocol):
    """Asynchronous compliance audit engine port decoupling application from LangGraph."""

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
        ...
