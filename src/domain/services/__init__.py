"""Domain services package."""

from domain.services.citation_verifier import verify_finding_citation
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot
from domain.services.reference_canonicalizer import (
    canonicalize_article_ref,
    canonicalize_cross_references,
    extract_inline_references,
)

__all__ = [
    "canonicalize_article_ref",
    "canonicalize_cross_references",
    "evaluate_prefilter_snapshot",
    "extract_inline_references",
    "verify_finding_citation",
]
