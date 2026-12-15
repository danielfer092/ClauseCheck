"""Pure OASIS SARIF v2.1.0 compliance exporter with fail-closed citation grounding."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Final, Literal
from uuid import UUID

from domain.entities.audit import AuditReport
from domain.entities.audit_finding import RiskLevel
from domain.exceptions import UnverifiedCitationError
from domain.ports.compliance_artifacts import TextScrubberPort
from domain.services.artifact_sanitizer import (
    neutralize_github_workflow_commands,
    normalize_sarif_relative_uri,
)

SARIF_SCHEMA_URI: Final[str] = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION: Final[str] = "2.1.0"
_NON_ALNUM_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Z0-9]+")
_CONTROL_STRIP_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

RISK_TO_SARIF_LEVEL: Final[dict[RiskLevel, Literal["error", "warning", "note"]]] = {
    RiskLevel.UNACCEPTABLE: "error",
    RiskLevel.HIGH: "error",
    RiskLevel.LIMITED: "warning",
    RiskLevel.MINIMAL: "note",
}


def build_sarif_rule_id(violated_clause_ref: str) -> str:
    """Derive a stable canonical SARIF ruleId from a violated normative clause reference."""
    normalized = _NON_ALNUM_RE.sub("-", violated_clause_ref.strip().upper()).strip("-")
    if not normalized:
        return "CLAUSECHECK-UNSPECIFIED"
    return f"CLAUSECHECK-{normalized[:80]}"


def compute_sarif_fingerprint(
    *,
    rule_id: str,
    normalized_uri: str,
    line_number: int | None,
    chunk_id: UUID,
) -> str:
    """Compute deterministic SHA-256 hex primaryLocationLineHash for Code Scanning."""
    line_part = str(line_number) if line_number is not None else "0"
    payload = f"{rule_id}|{normalized_uri}|{line_part}|{chunk_id}".encode()
    return hashlib.sha256(payload).hexdigest()


def _sanitize_message_text(text: str, scrubber: TextScrubberPort | None) -> str:
    cleaned = _CONTROL_STRIP_RE.sub("", text)
    cleaned = neutralize_github_workflow_commands(cleaned)
    if scrubber is not None:
        cleaned = scrubber.scrub(cleaned)
    return cleaned


def export_audit_report_to_sarif(
    report: AuditReport,
    *,
    tool_name: str = "ClauseCheck",
    tool_version: str = "0.1.0",
    information_uri: str = "https://github.com/danielfer092/ClauseCheck",
    text_scrubber: TextScrubberPort | None = None,
) -> dict[str, Any]:
    """Serialize a verified AuditReport into an OASIS SARIF v2.1.0 dictionary."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if (
            not finding.citation_verified
            or finding.chunk_id is None
            or finding.version_date is None
        ):
            raise UnverifiedCitationError(
                "SARIF export requires citation_verified=True with chunk_id and version_date."
            )

        safe_clause_ref = _sanitize_message_text(finding.violated_clause_ref, text_scrubber)
        rule_id = build_sarif_rule_id(safe_clause_ref)
        sarif_level = RISK_TO_SARIF_LEVEL[finding.risk_level]

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": safe_clause_ref,
                "shortDescription": {"text": safe_clause_ref},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "violated_clause_ref": safe_clause_ref,
                    "version_date": finding.version_date.isoformat(),
                    "chunk_id": str(finding.chunk_id),
                },
            }

        normalized_uri, path_neutralized = normalize_sarif_relative_uri(finding.source_file)
        physical_location: dict[str, Any] = {
            "artifactLocation": {
                "uri": normalized_uri,
                "uriBaseId": "%SRCROOT%",
            }
        }
        if finding.line_number is not None and finding.line_number >= 1:
            physical_location["region"] = {"startLine": finding.line_number}

        message_raw = (
            f"[{finding.risk_level.value}] {safe_clause_ref}: "
            f"{finding.explanation} (Evidence: {finding.evidence})"
        )
        message_text = _sanitize_message_text(message_raw, text_scrubber)
        fingerprint = compute_sarif_fingerprint(
            rule_id=rule_id,
            normalized_uri=normalized_uri,
            line_number=finding.line_number,
            chunk_id=finding.chunk_id,
        )

        result_properties: dict[str, Any] = {
            "risk_level": finding.risk_level.value,
            "violated_clause_ref": safe_clause_ref,
            "chunk_id": str(finding.chunk_id),
            "version_date": finding.version_date.isoformat(),
            "citation_verified": True,
            "needs_human_review": finding.needs_human_review,
            "path_neutralized": path_neutralized,
        }
        if finding.required_artifact is not None:
            result_properties["required_artifact"] = _sanitize_message_text(
                finding.required_artifact,
                text_scrubber,
            )

        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_level,
                "message": {"text": message_text},
                "locations": [{"physicalLocation": physical_location}],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": result_properties,
            }
        )

    ordered_rules = [rules_by_id[key] for key in sorted(rules_by_id)]
    safe_repo_name = _sanitize_message_text(report.repository_name, text_scrubber)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": information_uri,
                        "rules": ordered_rules,
                    }
                },
                "results": results,
                "properties": {
                    "repository_name": safe_repo_name,
                    "audit_date": report.audit_date.isoformat(),
                    "overall_risk_level": report.overall_risk_level.value,
                    "grounding_status": report.grounding_status.value,
                    "short_circuited": report.short_circuited,
                    "needs_human_review": report.needs_human_review,
                    "rejected_findings_count": report.rejected_findings_count,
                    "retrieved_chunks_count": report.retrieved_chunks_count,
                },
            }
        ],
    }
