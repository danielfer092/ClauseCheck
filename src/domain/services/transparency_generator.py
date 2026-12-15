"""Pure deterministic Markdown generators for Model Cards, Art. 50 Notices, and PR summaries."""

from __future__ import annotations

from typing import Final

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import AuditFinding
from domain.entities.prefilter import SignalCategory
from domain.exceptions import UnverifiedCitationError
from domain.ports.compliance_artifacts import TextScrubberPort
from domain.services.artifact_sanitizer import (
    escape_markdown_and_html,
    normalize_sarif_relative_uri,
)

PR_COMMENT_MARKER: Final[str] = "<!-- clausecheck-compliance-summary -->"


def _scrub(text: str, scrubber: TextScrubberPort | None) -> str:
    return scrubber.scrub(text) if scrubber is not None else text


def _safe_text(
    text: str,
    *,
    scrubber: TextScrubberPort | None,
    inline_table: bool = False,
) -> str:
    return escape_markdown_and_html(_scrub(text, scrubber), inline_table=inline_table)


def _assert_all_findings_verified(report: AuditReport) -> list[AuditFinding]:
    verified: list[AuditFinding] = []
    for finding in report.findings:
        if (
            not finding.citation_verified
            or finding.chunk_id is None
            or finding.version_date is None
        ):
            raise UnverifiedCitationError(
                "Compliance transparency artifacts require citation_verified=True "
                "with chunk_id and version_date."
            )
        verified.append(finding)
    return verified


def _human_review_banner(report: AuditReport, scrubber: TextScrubberPort | None) -> list[str]:
    if not report.needs_human_review and report.grounding_status == GroundingStatus.VERIFIED:
        return []
    lines = [
        "> [!WARNING]",
        "> **HUMAN REVIEW REQUIRED:** Deterministic escalation or non-verified grounding "
        "is active for this audit.",
    ]
    for reason in report.escalation_reasons:
        lines.append(f"> - {_safe_text(reason, scrubber=scrubber)}")
    if not report.escalation_reasons and report.grounding_status != GroundingStatus.VERIFIED:
        lines.append(f"> - Grounding status: `{report.grounding_status.value}`.")
    lines.append("")
    return lines


def generate_model_card_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str:
    """Generate a deterministic, citation-grounded Model Card / System Card in Markdown."""
    findings = _assert_all_findings_verified(report)
    repo_safe = _safe_text(report.repository_name, scrubber=text_scrubber)
    assessment = report.prefilter_assessment
    providers = sorted(
        {
            _safe_text(sig.provider_name, scrubber=text_scrubber, inline_table=True)
            for sig in assessment.signals
            if sig.provider_name
        }
    )
    shadow_signals = [sig for sig in assessment.signals if sig.category == SignalCategory.SHADOW_AI]

    lines: list[str] = [
        f"# ClauseCheck Model & System Card: {repo_safe}",
        "",
        *_human_review_banner(report, text_scrubber),
        "## System Overview",
        "",
        f"- **Repository:** {repo_safe}",
        f"- **Audit Date:** `{report.audit_date.isoformat()}`",
        f"- **Scanned Python Files:** `{assessment.scanned_python_files}`",
        f"- **Detected AI Signals:** `{len(assessment.signals)}` "
        f"(Shadow AI signals: `{len(shadow_signals)}`)",
        f"- **Detected Providers:** {', '.join(providers) if providers else 'None detected'}",
        "",
        "## Compliance & Risk Posture",
        "",
        f"- **Overall Risk Level:** `{report.overall_risk_level.value}`",
        f"- **Grounding Status:** `{report.grounding_status.value}`",
        f"- **Short-Circuited (€0):** `{str(report.short_circuited).lower()}`",
        f"- **Needs Human Review:** `{str(report.needs_human_review).lower()}`",
        f"- **Rejected Unverified Candidates:** `{report.rejected_findings_count}`",
        "",
        "## Grounded Compliance Findings & Required Artifacts",
        "",
    ]

    if findings:
        lines.extend(
            [
                "| Risk | Source | Clause | Chunk ID | Version Date | Required Artifact |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in findings:
            safe_uri, _ = normalize_sarif_relative_uri(finding.source_file)
            loc_raw = f"{safe_uri}:{finding.line_number}" if finding.line_number else safe_uri
            safe_loc = _safe_text(loc_raw, scrubber=text_scrubber, inline_table=True)
            clause = _safe_text(
                finding.violated_clause_ref, scrubber=text_scrubber, inline_table=True
            )
            artifact = (
                _safe_text(finding.required_artifact, scrubber=text_scrubber, inline_table=True)
                if finding.required_artifact
                else "None"
            )
            version_str = finding.version_date.isoformat() if finding.version_date else "N/A"
            lines.append(
                f"| `{finding.risk_level.value}` | `{safe_loc}` | {clause} | "
                f"`{finding.chunk_id}` | `{version_str}` | {artifact} |"
            )
    else:
        lines.append("No verified compliance findings were emitted.")

    lines.extend(["", "## Normative Provenance Ledger", ""])
    if report.retrieved_provenance:
        lines.extend(
            [
                "| Norm | Article | Source Type | Hierarchy | Version Date | Chunk ID |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for prov in report.retrieved_provenance:
            norm_safe = _safe_text(prov.norm_name, scrubber=text_scrubber, inline_table=True)
            art_safe = _safe_text(prov.article_ref, scrubber=text_scrubber, inline_table=True)
            lines.append(
                f"| {norm_safe} | {art_safe} | `{prov.source_type.value}` | "
                f"`{int(prov.hierarchy_level)}` | `{prov.valid_from.isoformat()}` | "
                f"`{prov.chunk_id}` |"
            )
    else:
        lines.append("No normative chunks retrieved (short-circuited or empty corpus match).")

    lines.append("")
    return "\n".join(lines)


def generate_art50_transparency_notice_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str:
    """Generate a deterministic EU AI Act Article 50 Transparency Notice in Markdown."""
    findings = _assert_all_findings_verified(report)
    repo_safe = _safe_text(report.repository_name, scrubber=text_scrubber)
    assessment = report.prefilter_assessment

    capabilities = sorted({sig.category.value for sig in assessment.signals})
    providers = sorted(
        {
            _safe_text(sig.provider_name, scrubber=text_scrubber)
            for sig in assessment.signals
            if sig.provider_name
        }
    )

    safe_tags = [
        _safe_text(tag, scrubber=text_scrubber) for tag in assessment.candidate_regulatory_tags
    ]

    lines: list[str] = [
        f"# EU AI Act Article 50 Transparency Notice: {repo_safe}",
        "",
        *_human_review_banner(report, text_scrubber),
        "## 1. Automated AI System Disclosure",
        "",
        f"This system (`{repo_safe}`) was audited on `{report.audit_date.isoformat()}` "
        "against EU AI Act (Regulation (EU) 2024/1689, Article 50) transparency obligations.",
        "",
        "## 2. Detected AI Capabilities & External Providers",
        "",
        f"- **Detected Signal Categories:** "
        f"{', '.join(capabilities) if capabilities else 'None detected'}",
        f"- **External / Internal AI Providers:** "
        f"{', '.join(providers) if providers else 'None detected'}",
        f"- **Candidate Regulatory Tags:** {', '.join(safe_tags) if safe_tags else 'None'}",
        "",
        "## 3. Grounded Legal Basis & Verified Citations",
        "",
    ]

    if findings:
        for finding in findings:
            safe_uri, _ = normalize_sarif_relative_uri(finding.source_file)
            safe_uri_md = _safe_text(safe_uri, scrubber=text_scrubber, inline_table=True)
            clause = _safe_text(finding.violated_clause_ref, scrubber=text_scrubber)
            expl = _safe_text(finding.explanation, scrubber=text_scrubber)
            version_str = finding.version_date.isoformat() if finding.version_date else "N/A"
            lines.append(
                f"- **{clause}** (`{finding.risk_level.value}`, `{safe_uri_md}`, "
                f"chunk `{finding.chunk_id}`, version `{version_str}`): {expl}"
            )
    else:
        lines.append("- No verified Article 50 or compliance findings detected in this snapshot.")

    lines.extend(
        [
            "",
            "## 4. Human Oversight & Legal Notice",
            "",
            f"- **Needs Human Review:** `{str(report.needs_human_review).lower()}`",
            f"- **Grounding Status:** `{report.grounding_status.value}`",
            "- **Not Legal Advice:** This deterministic compliance notice supports engineering "
            "and compliance review and does not constitute formal legal advice. Qualified "
            "human sign-off is required whenever `needs_human_review=true`.",
            "",
        ]
    )
    return "\n".join(lines)


def generate_pr_summary_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str:
    """Generate an idempotent, workflow-command-safe Pull Request summary in Markdown."""
    findings = _assert_all_findings_verified(report)
    repo_safe = _safe_text(report.repository_name, scrubber=text_scrubber)

    lines: list[str] = [
        PR_COMMENT_MARKER,
        f"## ClauseCheck Compliance Summary: {repo_safe}",
        "",
        *_human_review_banner(report, text_scrubber),
        f"- **Overall Risk:** `{report.overall_risk_level.value}`",
        f"- **Grounding Status:** `{report.grounding_status.value}`",
        f"- **Audit Date:** `{report.audit_date.isoformat()}`",
        f"- **Short-Circuited (€0):** `{str(report.short_circuited).lower()}`",
        f"- **Verified Findings:** `{len(findings)}` "
        f"(Rejected unverified: `{report.rejected_findings_count}`)",
        "",
    ]

    if findings:
        lines.extend(
            [
                "| Risk | Location | Clause | Chunk ID |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in findings:
            safe_uri, _ = normalize_sarif_relative_uri(finding.source_file)
            loc_raw = f"{safe_uri}:{finding.line_number}" if finding.line_number else safe_uri
            safe_loc = _safe_text(loc_raw, scrubber=text_scrubber, inline_table=True)
            clause = _safe_text(
                finding.violated_clause_ref, scrubber=text_scrubber, inline_table=True
            )
            lines.append(
                f"| `{finding.risk_level.value}` | `{safe_loc}` | {clause} | `{finding.chunk_id}` |"
            )
    else:
        lines.append("No verified compliance violations detected.")

    lines.append("")
    return "\n".join(lines)
