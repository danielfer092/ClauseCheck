"""Pure deterministic canonicalization and inline extraction of legal references."""

from __future__ import annotations

import re
from collections.abc import Sequence

from domain.exceptions import InvalidNormativeChunkError

_WHITESPACE_RE = re.compile(r"\s+")
_ARTICLE_RE = re.compile(
    r"^(?:article|art\.?|art[ií]culo)\s+(\d+[a-z]?)((?:\s*(?:\([a-z0-9]+\)|\.[a-z0-9]+))*)$",
    re.IGNORECASE,
)
_SUBCLAUSE_TOKEN_RE = re.compile(r"\(([a-z0-9]+)\)|\.([a-z0-9]+)", re.IGNORECASE)
_ANNEX_RE = re.compile(r"^(?:annex|anexo)\s+([ivxlcdm]+|\d+[a-z]?)$", re.IGNORECASE)
_RECITAL_RE = re.compile(r"^(?:recital|considerando)\s+(\d+)$", re.IGNORECASE)
_SECTION_RE = re.compile(
    r"^(?:section|secci[oó]n)\s+([0-9]+(?:\.[0-9]+)*[a-z]?)$",
    re.IGNORECASE,
)
_CLAUSE_RE = re.compile(
    r"^(?:clause|cl[aá]usula)\s+([0-9]+(?:\.[0-9]+)*[a-z]?)$",
    re.IGNORECASE,
)
_INLINE_REF_RE = re.compile(
    r"\b(?:"
    r"(?:article|art\.?|art[ií]culo)\s+\d+[a-z]?(?:\s*(?:\([a-z0-9]+\)|\.[a-z0-9]+))*"
    r"|(?:annex|anexo)\s+(?:[ivxlcdm]+|\d+[a-z]?)\b"
    r"|(?:recital|considerando)\s+\d+\b"
    r")",
    re.IGNORECASE,
)


def _collapse_spaces(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidNormativeChunkError("Reference identifier must be a string.")
    collapsed = _WHITESPACE_RE.sub(" ", value).strip()
    if not collapsed:
        raise InvalidNormativeChunkError("Reference identifier must be a non-empty string.")
    return collapsed


def canonicalize_article_ref(raw_ref: str) -> str:
    """Normalize multilingual article, sub-clause, annex, recital, and section references."""
    cleaned = _collapse_spaces(raw_ref)

    article_match = _ARTICLE_RE.match(cleaned)
    if article_match:
        base_num = article_match.group(1).lower()
        subclauses_raw = article_match.group(2)
        if not subclauses_raw:
            return f"Art. {base_num}"
        tokens = [
            (m.group(1) or m.group(2)).lower()
            for m in _SUBCLAUSE_TOKEN_RE.finditer(subclauses_raw)
        ]
        formatted_sub = "".join(f"({token})" for token in tokens)
        return f"Art. {base_num}{formatted_sub}"

    annex_match = _ANNEX_RE.match(cleaned)
    if annex_match:
        return f"Annex {annex_match.group(1).upper()}"

    recital_match = _RECITAL_RE.match(cleaned)
    if recital_match:
        return f"Recital {recital_match.group(1)}"

    section_match = _SECTION_RE.match(cleaned)
    if section_match:
        return f"Section {section_match.group(1).lower()}"

    clause_match = _CLAUSE_RE.match(cleaned)
    if clause_match:
        return f"Clause {clause_match.group(1).lower()}"

    return cleaned


def canonicalize_cross_references(
    raw_refs: Sequence[str],
    *,
    self_ref: str | None = None,
) -> list[str]:
    """Canonicalize, deduplicate, and optionally strip self-references from cross-references."""
    canonical_self = canonicalize_article_ref(self_ref) if self_ref is not None else None
    seen: set[str] = set()
    normalized: list[str] = []

    for item in raw_refs:
        if not isinstance(item, str):
            raise InvalidNormativeChunkError("cross_references entries must be strings.")
        if not item.strip():
            continue
        canonical = canonicalize_article_ref(item)
        if canonical_self is not None and canonical == canonical_self:
            continue
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)

    return normalized


def extract_inline_references(
    text: str,
    *,
    self_ref: str | None = None,
) -> list[str]:
    """Extract canonical inline legal citations from text in first-seen order."""
    if not isinstance(text, str) or not text.strip():
        return []
    matches = [match.group(0) for match in _INLINE_REF_RE.finditer(text)]
    return canonicalize_cross_references(matches, self_ref=self_ref)
