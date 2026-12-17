"""Domain services package with lazy re-exports to prevent entity/service import cycles."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from domain.services.artifact_sanitizer import (
        escape_markdown_and_html,
        evaluate_risk_gate,
        neutralize_github_workflow_commands,
        normalize_sarif_relative_uri,
    )
    from domain.services.audit_rules import (
        build_retrieval_queries,
        compute_overall_risk_level,
        validate_chunk_scope,
        verify_candidate_findings,
    )
    from domain.services.citation_verifier import verify_finding_citation
    from domain.services.prefilter_evaluator import (
        evaluate_prefilter_snapshot,
        match_http_ai_endpoint,
    )
    from domain.services.prompt_guardrail import (
        build_guardrailed_payload,
        generate_crypto_nonce,
        sanitize_untrusted_text,
    )
    from domain.services.reference_canonicalizer import (
        canonicalize_article_ref,
        canonicalize_cross_references,
        extract_inline_references,
    )
    from domain.services.sarif_exporter import (
        RISK_TO_SARIF_LEVEL,
        build_sarif_rule_id,
        compute_sarif_fingerprint,
        export_audit_report_to_sarif,
    )
    from domain.services.transparency_generator import (
        PR_COMMENT_MARKER,
        generate_art50_transparency_notice_markdown,
        generate_model_card_markdown,
        generate_pr_summary_markdown,
    )

__all__ = [
    "PR_COMMENT_MARKER",
    "RISK_TO_SARIF_LEVEL",
    "build_guardrailed_payload",
    "build_retrieval_queries",
    "build_sarif_rule_id",
    "canonicalize_article_ref",
    "canonicalize_cross_references",
    "compute_overall_risk_level",
    "compute_sarif_fingerprint",
    "escape_markdown_and_html",
    "evaluate_prefilter_snapshot",
    "evaluate_risk_gate",
    "export_audit_report_to_sarif",
    "extract_inline_references",
    "generate_art50_transparency_notice_markdown",
    "generate_crypto_nonce",
    "generate_model_card_markdown",
    "generate_pr_summary_markdown",
    "match_http_ai_endpoint",
    "neutralize_github_workflow_commands",
    "normalize_sarif_relative_uri",
    "sanitize_untrusted_text",
    "validate_chunk_scope",
    "verify_candidate_findings",
    "verify_finding_citation",
]


def __getattr__(name: str) -> object:
    if name in {
        "escape_markdown_and_html",
        "evaluate_risk_gate",
        "neutralize_github_workflow_commands",
        "normalize_sarif_relative_uri",
    }:
        from domain.services import artifact_sanitizer

        return getattr(artifact_sanitizer, name)
    if name in {
        "build_retrieval_queries",
        "compute_overall_risk_level",
        "validate_chunk_scope",
        "verify_candidate_findings",
    }:
        from domain.services import audit_rules

        return getattr(audit_rules, name)
    if name in {"build_guardrailed_payload", "generate_crypto_nonce", "sanitize_untrusted_text"}:
        from domain.services import prompt_guardrail

        return getattr(prompt_guardrail, name)
    if name == "verify_finding_citation":
        from domain.services import citation_verifier

        return citation_verifier.verify_finding_citation
    if name in {"evaluate_prefilter_snapshot", "match_http_ai_endpoint"}:
        from domain.services import prefilter_evaluator

        return getattr(prefilter_evaluator, name)
    if name in {
        "canonicalize_article_ref",
        "canonicalize_cross_references",
        "extract_inline_references",
    }:
        from domain.services import reference_canonicalizer

        return getattr(reference_canonicalizer, name)
    if name in {
        "RISK_TO_SARIF_LEVEL",
        "build_sarif_rule_id",
        "compute_sarif_fingerprint",
        "export_audit_report_to_sarif",
    }:
        from domain.services import sarif_exporter

        return getattr(sarif_exporter, name)
    if name in {
        "PR_COMMENT_MARKER",
        "generate_art50_transparency_notice_markdown",
        "generate_model_card_markdown",
        "generate_pr_summary_markdown",
    }:
        from domain.services import transparency_generator

        return getattr(transparency_generator, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
