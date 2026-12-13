"""Domain services package with lazy re-exports to prevent entity/service import cycles."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from domain.services.audit_rules import (
        build_retrieval_queries,
        compute_overall_risk_level,
        validate_chunk_scope,
        verify_candidate_findings,
    )
    from domain.services.citation_verifier import verify_finding_citation
    from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot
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

__all__ = [
    "build_guardrailed_payload",
    "build_retrieval_queries",
    "canonicalize_article_ref",
    "canonicalize_cross_references",
    "compute_overall_risk_level",
    "evaluate_prefilter_snapshot",
    "extract_inline_references",
    "generate_crypto_nonce",
    "sanitize_untrusted_text",
    "validate_chunk_scope",
    "verify_candidate_findings",
    "verify_finding_citation",
]


def __getattr__(name: str) -> object:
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
    if name == "evaluate_prefilter_snapshot":
        from domain.services import prefilter_evaluator

        return prefilter_evaluator.evaluate_prefilter_snapshot
    if name in {
        "canonicalize_article_ref",
        "canonicalize_cross_references",
        "extract_inline_references",
    }:
        from domain.services import reference_canonicalizer

        return getattr(reference_canonicalizer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
