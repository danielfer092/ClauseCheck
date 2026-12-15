"""Unit tests for pure OASIS SARIF v2.1.0 exporter."""

from __future__ import annotations

import json
from datetime import date
from uuid import uuid4

import pytest

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import UnverifiedCitationError
from domain.services.sarif_exporter import (
    RISK_TO_SARIF_LEVEL,
    build_sarif_rule_id,
    compute_sarif_fingerprint,
    export_audit_report_to_sarif,
)


class _FakeScrubber:
    def scrub(self, text: str) -> str:
        return text.replace("AIza" + ("0" * 16), "[REDACTED]")


def _make_verified_finding(
    *,
    risk: RiskLevel,
    source_file: str = "./src\\ai/model.py",
    line_number: int | None = 12,
    clause_ref: str = "EU AI Act Art. 5(1)(d)",
    evidence: str = "Uses biometric recognition.",
) -> AuditFinding:
    return AuditFinding(
        risk_level=risk,
        source_file=source_file,
        line_number=line_number,
        evidence=evidence,
        violated_clause_ref=clause_ref,
        chunk_id=uuid4(),
        version_date=date(2025, 2, 2),
        explanation="Prohibited biometric practice detected.",
        required_artifact="DPIA",
        needs_human_review=False,
        citation_verified=True,
    )


def _make_report(findings: list[AuditFinding], *, overall: RiskLevel) -> AuditReport:
    assessment = PrefilterAssessment(
        repository_root_name="sample-ai",
        scanned_python_files=2,
        requires_llm_audit=True,
        needs_human_review=False,
    )
    return AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="sample-ai",
        short_circuited=False,
        overall_risk_level=overall,
        grounding_status=GroundingStatus.VERIFIED,
        findings=findings,
        needs_human_review=False,
        rejected_findings_count=0,
        retrieved_chunks_count=3,
        prefilter_assessment=assessment,
    )


def test_sarif_exporter_maps_risk_levels_normalizes_paths_and_scrubs_secrets() -> None:
    """Exported SARIF v2.1.0 enforces schema, severity mapping, relative URI, and scrubbing."""
    fake_secret = "AIza" + ("0" * 16)
    findings = [
        _make_verified_finding(
            risk=RiskLevel.UNACCEPTABLE,
            source_file="./src\\bio.py",
            line_number=10,
            clause_ref="EU AI Act Art. 5(1)(d)",
            evidence=f"Hardcoded {fake_secret}",
        ),
        _make_verified_finding(
            risk=RiskLevel.HIGH,
            source_file="src/cv.py",
            line_number=None,
            clause_ref="EU AI Act Art. 6(2)",
        ),
        _make_verified_finding(
            risk=RiskLevel.LIMITED,
            source_file="../escape/bot.py",
            line_number=5,
            clause_ref="EU AI Act Art. 50(1)",
        ),
        _make_verified_finding(
            risk=RiskLevel.MINIMAL,
            source_file="/etc/passwd",
            line_number=1,
            clause_ref="Internal Policy POL-01",
        ),
    ]
    report = _make_report(findings, overall=RiskLevel.UNACCEPTABLE)
    sarif = export_audit_report_to_sarif(
        report,
        tool_version="0.5.0",
        text_scrubber=_FakeScrubber(),
    )
    serialized = json.dumps(sarif)
    assert fake_secret not in serialized

    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ClauseCheck"
    assert run["tool"]["driver"]["version"] == "0.5.0"

    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 4
    assert [r["id"] for r in rules] == sorted(r["id"] for r in rules)

    results = run["results"]
    assert len(results) == 4
    assert [r["level"] for r in results] == [
        RISK_TO_SARIF_LEVEL[RiskLevel.UNACCEPTABLE],
        RISK_TO_SARIF_LEVEL[RiskLevel.HIGH],
        RISK_TO_SARIF_LEVEL[RiskLevel.LIMITED],
        RISK_TO_SARIF_LEVEL[RiskLevel.MINIMAL],
    ]

    loc0 = results[0]["locations"][0]["physicalLocation"]
    assert loc0["artifactLocation"]["uri"] == "src/bio.py"
    assert loc0["region"]["startLine"] == 10
    assert results[0]["properties"]["path_neutralized"] is False
    assert results[0]["properties"]["citation_verified"] is True
    assert results[0]["properties"]["required_artifact"] == "DPIA"

    loc1 = results[1]["locations"][0]["physicalLocation"]
    assert "region" not in loc1

    assert results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "_redacted_unsafe_path_"
    )
    assert results[2]["properties"]["path_neutralized"] is True
    assert results[3]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "_redacted_unsafe_path_"
    )
    assert results[3]["properties"]["path_neutralized"] is True

    fp_expected = compute_sarif_fingerprint(
        rule_id=build_sarif_rule_id("EU AI Act Art. 5(1)(d)"),
        normalized_uri="src/bio.py",
        line_number=10,
        chunk_id=findings[0].chunk_id,  # type: ignore[arg-type]
    )
    assert results[0]["partialFingerprints"]["primaryLocationLineHash"] == fp_expected
    assert run["properties"]["repository_name"] == "sample-ai"
    assert "tenant_id" not in run["properties"]


def test_sarif_exporter_fails_closed_on_unverified_finding() -> None:
    """Passing an unverified finding bypassed via model_construct raises UnverifiedCitationError."""
    unverified = AuditFinding.model_construct(
        risk_level=RiskLevel.HIGH,
        source_file="src/app.py",
        line_number=1,
        evidence="Bypass",
        violated_clause_ref="EU AI Act Art. 5",
        chunk_id=None,
        version_date=None,
        explanation="Unverified",
        required_artifact=None,
        needs_human_review=True,
        citation_verified=False,
    )
    report = AuditReport.model_construct(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="sample-ai",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.FAILED,
        findings=[unverified],
        needs_human_review=True,
        escalation_reasons=[],
        rejected_findings_count=1,
        verification_warnings=[],
        unresolved_cross_references=[],
        retrieved_chunks_count=0,
        retrieved_provenance=[],
        citation_retry_attempts=0,
        prefilter_assessment=PrefilterAssessment(
            repository_root_name="sample-ai",
            scanned_python_files=1,
            requires_llm_audit=True,
            needs_human_review=True,
        ),
    )
    with pytest.raises(UnverifiedCitationError):
        export_audit_report_to_sarif(report)


def test_sarif_exporter_sanitizes_violated_clause_ref_in_rules_and_properties() -> None:
    """violated_clause_ref is scrubbed and defanged across rules[], properties, and ruleId."""
    fake_secret = "AIza" + ("0" * 16)
    finding = _make_verified_finding(
        risk=RiskLevel.HIGH,
        source_file="src/app.py",
        line_number=7,
        clause_ref=f"Art. 6\x07 ::error::cmd {fake_secret}",
    )
    report = _make_report([finding], overall=RiskLevel.HIGH)

    sarif = export_audit_report_to_sarif(report, text_scrubber=_FakeScrubber())
    serialized = json.dumps(sarif)
    assert fake_secret not in serialized
    assert "\x07" not in serialized

    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert "::error" not in rule["name"].lower()
    assert "\\:\\:error" in rule["name"]
    assert rule["shortDescription"]["text"] == rule["name"]
    assert rule["properties"]["violated_clause_ref"] == rule["name"]
    assert sarif["runs"][0]["results"][0]["properties"]["violated_clause_ref"] == rule["name"]
