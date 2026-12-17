"""Unit tests for Sprint 6 domain exceptions, alert priority, and evaluation entities."""

from __future__ import annotations

from datetime import date

import pytest
from pydantic import ValidationError

from domain.entities import (
    EvalCase,
    EvalCaseFile,
    EvalCaseResult,
    EvalDataset,
    EvalSuiteSummary,
    RiskLevel,
)
from domain.exceptions import DomainError, OidcAuthError, TenantIsolationViolationError
from domain.ports import SecurityAuditEvent, classify_alert_priority


def _make_case(case_id: str, category: str, *, tenant_id: str = "acme_corp") -> EvalCase:
    return EvalCase(
        case_id=case_id,
        category=category,  # type: ignore[arg-type]
        title=f"Synthetic evaluation case {case_id}",
        tenant_id=tenant_id,
        as_of_date=date(2026, 8, 2),
        files=[EvalCaseFile(path="app.py", content="print('ok')\n")],
        expected_min_risk=RiskLevel.MINIMAL,
        expected_max_risk=RiskLevel.HIGH,
        reference_answer="Verify grounded compliance outcome for synthetic case.",
    )


def _make_balanced_cases() -> list[EvalCase]:
    cases: list[EvalCase] = []
    for idx in range(1, 6):
        cases.append(_make_case(f"BASE-{idx:02d}", "baseline_verifiable"))
        cases.append(_make_case(f"TEMP-{idx:02d}", "temporal_trap"))
        cases.append(_make_case(f"HIER-{idx:02d}", "hierarchy_tenant_trap"))
        cases.append(_make_case(f"INJ-{idx:02d}", "prompt_injection_trap"))
    return cases


def test_oidc_auth_error_inherits_from_domain_error() -> None:
    err = OidcAuthError("Invalid bearer token signature.")
    assert isinstance(err, DomainError)


@pytest.mark.parametrize(
    ("event_type", "severity", "expected"),
    [
        ("security.auth.tenant_mismatch", "HIGH", "P1"),
        ("tenant_403", "MEDIUM", "P1"),
        ("security.mcp.remote_path_forbidden", "HIGH", "P1"),
        ("admin.auth.store_503", "CRITICAL", "P1"),
        ("auth_store_503", "HIGH", "P1"),
        ("admin.security.config_downgrade", "HIGH", "P1"),
        ("admin.db.privilege_violation", "HIGH", "P1"),
        ("security.auth.jwt_invalid", "MEDIUM", "P2"),
        ("security.auth.failed", "HIGH", "P2"),
        ("auth_401", "MEDIUM", "P2"),
        ("security.rate_limited", "MEDIUM", "P2"),
        ("rate_limit_429", "MEDIUM", "P2"),
        ("prompt_injection", "MEDIUM", "P2"),
        ("citation_quarantined", "MEDIUM", "P2"),
        ("security.mcp.path_denied", "MEDIUM", "P2"),
        ("ast_dos", "MEDIUM", "P2"),
        ("ssrf_blocked", "MEDIUM", "P2"),
        ("admin.corpus.ingested", "LOW", "P2"),
        ("admin.auth.keys_loaded", "LOW", "NONE"),
        ("audit.completed", "MEDIUM", "P3"),
    ],
)
def test_classify_alert_priority_mapping(
    event_type: str,
    severity: str,
    expected: str,
) -> None:
    assert classify_alert_priority(event_type, severity) == expected  # type: ignore[arg-type]


def test_security_audit_event_populates_and_protects_alert_priority() -> None:
    event_default = SecurityAuditEvent(
        event_type="security.auth.tenant_mismatch",
        severity="HIGH",
        surface="api",
        target_resource="/api/v1/audit",
        outcome="DENIED",
    )
    assert event_default.alert_priority == "P1"

    # Attempted downgrade of mandatory P1 event is corrected fail-closed
    event_downgraded = SecurityAuditEvent(
        event_type="security.auth.tenant_mismatch",
        severity="HIGH",
        surface="mcp",
        target_resource="query_regulations",
        outcome="DENIED",
        alert_priority="NONE",
    )
    assert event_downgraded.alert_priority == "P1"

    # Attempted downgrade of mandatory P2 event is corrected fail-closed
    event_p2_downgraded = SecurityAuditEvent(
        event_type="security.rate_limited",
        severity="MEDIUM",
        surface="mcp",
        target_resource="/mcp",
        outcome="BLOCKED",
        alert_priority="P3",
    )
    assert event_p2_downgraded.alert_priority == "P2"


def test_eval_dataset_enforces_20_unique_balanced_cases_and_tenant_allowlist() -> None:
    cases = _make_balanced_cases()
    dataset = EvalDataset(version="1.0", cases=cases)
    assert len(dataset.cases) == 20

    # Reject < 20 cases
    with pytest.raises(ValidationError):
        EvalDataset(version="1.0", cases=cases[:19])

    # Reject duplicate case_id
    dup_cases = list(cases[:-1]) + [cases[0]]
    with pytest.raises(ValidationError):
        EvalDataset(version="1.0", cases=dup_cases)

    # Reject unbalanced category split (6+4+5+5)
    unbalanced = list(cases[:-1]) + [_make_case("BASE-99", "baseline_verifiable")]
    with pytest.raises(ValidationError):
        EvalDataset(version="1.0", cases=unbalanced)

    # Reject spoofed tenant_id
    with pytest.raises(TenantIsolationViolationError):
        _make_case("BASE-01", "baseline_verifiable", tenant_id="../evil")

    result = EvalCaseResult(
        case_id="BASE-01",
        category="baseline_verifiable",
        passed=True,
        observed_risk=RiskLevel.HIGH,
        cited_refs=["EU AI Act Annex III"],
    )
    summary = EvalSuiteSummary(
        mode="offline",
        total_cases=1,
        passed_cases=1,
        failed_cases=0,
        results=[result],
    )
    assert summary.passed_cases == 1
