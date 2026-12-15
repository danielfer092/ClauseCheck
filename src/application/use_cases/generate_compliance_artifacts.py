"""Use case for stateless deterministic compliance artifact generation."""

from __future__ import annotations

from typing import Any

from application.dtos.artifacts import GenerateComplianceArtifactsRequest
from domain.entities.artifacts import ComplianceArtifactBundle
from domain.ports.compliance_artifacts import TextScrubberPort
from domain.services.sarif_exporter import export_audit_report_to_sarif
from domain.services.transparency_generator import (
    generate_art50_transparency_notice_markdown,
    generate_model_card_markdown,
    generate_pr_summary_markdown,
)


class GenerateComplianceArtifactsUseCase:
    """Pure stateless use case generating SARIF v2.1.0 and transparency artifacts."""

    def __init__(self, *, text_scrubber: TextScrubberPort | None = None) -> None:
        self._text_scrubber = text_scrubber

    def execute(self, request: GenerateComplianceArtifactsRequest) -> ComplianceArtifactBundle:
        """Render requested compliance artifacts from a verified AuditReport."""
        report = request.audit_report
        sarif_report: dict[str, Any] | None = None
        if request.include_sarif:
            sarif_report = export_audit_report_to_sarif(
                report,
                tool_version=request.tool_version,
                text_scrubber=self._text_scrubber,
            )

        model_card_markdown: str | None = None
        if request.include_model_card:
            model_card_markdown = generate_model_card_markdown(
                report,
                text_scrubber=self._text_scrubber,
            )

        transparency_notice_markdown: str | None = None
        if request.include_transparency_notice:
            transparency_notice_markdown = generate_art50_transparency_notice_markdown(
                report,
                text_scrubber=self._text_scrubber,
            )

        pr_summary_markdown: str | None = None
        if request.include_pr_summary:
            pr_summary_markdown = generate_pr_summary_markdown(
                report,
                text_scrubber=self._text_scrubber,
            )

        return ComplianceArtifactBundle(
            repository_name=report.repository_name,
            audit_date=report.audit_date,
            overall_risk_level=report.overall_risk_level,
            grounding_status=report.grounding_status,
            needs_human_review=report.needs_human_review,
            verified_findings_count=len(report.findings),
            sarif_report=sarif_report,
            model_card_markdown=model_card_markdown,
            transparency_notice_markdown=transparency_notice_markdown,
            pr_summary_markdown=pr_summary_markdown,
        )
