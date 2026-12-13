"""YAML-based deterministic LegalDocumentParser adapter using yaml.safe_load."""

from __future__ import annotations

import asyncio
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from domain.entities.legal_document import ParsedClauseDraft, ParsedLegalDocument
from domain.entities.normative_chunk import HierarchyLevel, SourceType
from domain.exceptions import DomainError, LegalDocumentParseError
from domain.services.reference_canonicalizer import (
    canonicalize_article_ref,
    canonicalize_cross_references,
    extract_inline_references,
)


def _parse_iso_date(raw_value: object, field_name: str, source_doc: str) -> date:
    if isinstance(raw_value, datetime):
        raise LegalDocumentParseError(
            f"{field_name} in {source_doc!r} must be an ISO date (YYYY-MM-DD), not datetime."
        )
    if isinstance(raw_value, date):
        return raw_value
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        try:
            return date.fromisoformat(cleaned)
        except ValueError as exc:
            raise LegalDocumentParseError(
                f"Invalid ISO date for {field_name} in {source_doc!r}: {raw_value!r}."
            ) from exc
    raise LegalDocumentParseError(
        f"Invalid date type for {field_name} in {source_doc!r}: expected ISO date string."
    )


def _parse_optional_iso_date(
    raw_value: object,
    field_name: str,
    source_doc: str,
) -> date | None:
    if raw_value is None:
        return None
    return _parse_iso_date(raw_value, field_name, source_doc)


def _format_source_document(file_path: Path, workspace_root: Path | None) -> str:
    resolved_file = file_path.resolve()
    if workspace_root is not None:
        resolved_root = workspace_root.resolve()
        if resolved_file.is_relative_to(resolved_root):
            return resolved_file.relative_to(resolved_root).as_posix()
    return file_path.name


def _parse_single_yaml_file(file_path: Path, workspace_root: Path | None) -> ParsedLegalDocument:
    source_doc = _format_source_document(file_path, workspace_root)
    try:
        raw_text = file_path.read_text(encoding="utf-8")
        payload: Any = yaml.safe_load(raw_text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise LegalDocumentParseError(
            f"Failed to safely parse legal YAML document {source_doc!r}: {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise LegalDocumentParseError(
            f"Legal document {source_doc!r} must have a top-level YAML mapping."
        )

    missing_keys = [
        key
        for key in ("norm_name", "source_type", "hierarchy_level", "default_valid_from", "clauses")
        if key not in payload
    ]
    if missing_keys:
        joined_keys = ", ".join(missing_keys)
        raise LegalDocumentParseError(
            f"Legal document {source_doc!r} is missing required metadata: {joined_keys}."
        )

    try:
        source_type = SourceType(str(payload["source_type"]).strip())
    except ValueError as exc:
        raise LegalDocumentParseError(
            f"Invalid source_type in {source_doc!r}: {payload['source_type']!r}."
        ) from exc

    raw_level = payload["hierarchy_level"]
    if isinstance(raw_level, bool) or not isinstance(raw_level, int):
        raise LegalDocumentParseError(
            f"Invalid hierarchy_level in {source_doc!r}: must be integer 1..4."
        )
    try:
        hierarchy_level = HierarchyLevel(raw_level)
    except ValueError as exc:
        raise LegalDocumentParseError(
            f"Invalid hierarchy_level in {source_doc!r}: {raw_level!r}."
        ) from exc

    default_valid_from = _parse_iso_date(
        payload["default_valid_from"],
        "default_valid_from",
        source_doc,
    )
    default_valid_until = _parse_optional_iso_date(
        payload.get("default_valid_until"),
        "default_valid_until",
        source_doc,
    )

    raw_clauses = payload["clauses"]
    if not isinstance(raw_clauses, list):
        raise LegalDocumentParseError(
            f"'clauses' in {source_doc!r} must be a list of clause mappings."
        )

    parsed_clauses: list[ParsedClauseDraft] = []
    for idx, raw_clause in enumerate(raw_clauses):
        if not isinstance(raw_clause, dict):
            raise LegalDocumentParseError(
                f"Clause at index {idx} in {source_doc!r} must be a mapping."
            )
        if "article_ref" not in raw_clause or "content" not in raw_clause:
            raise LegalDocumentParseError(
                f"Clause at index {idx} in {source_doc!r} must include 'article_ref' and 'content'."
            )

        try:
            canonical_ref = canonicalize_article_ref(raw_clause["article_ref"])
        except DomainError as exc:
            raise LegalDocumentParseError(
                f"Invalid article_ref at clause index {idx} in {source_doc!r}: {exc}"
            ) from exc

        clause_valid_from = (
            _parse_iso_date(raw_clause["valid_from"], f"clauses[{idx}].valid_from", source_doc)
            if "valid_from" in raw_clause and raw_clause["valid_from"] is not None
            else default_valid_from
        )
        clause_valid_until = (
            _parse_optional_iso_date(
                raw_clause["valid_until"], f"clauses[{idx}].valid_until", source_doc
            )
            if "valid_until" in raw_clause
            else default_valid_until
        )

        explicit_refs = raw_clause.get("cross_references") or []
        if not isinstance(explicit_refs, list):
            raise LegalDocumentParseError(
                f"clauses[{idx}].cross_references in {source_doc!r} must be a list."
            )
        content_raw = raw_clause["content"]
        if not isinstance(content_raw, str):
            raise LegalDocumentParseError(
                f"clauses[{idx}].content in {source_doc!r} must be a string."
            )

        inline_refs = extract_inline_references(content_raw, self_ref=canonical_ref)
        try:
            merged_refs = canonicalize_cross_references(
                [*explicit_refs, *inline_refs],
                self_ref=canonical_ref,
            )
            parsed_clauses.append(
                ParsedClauseDraft(
                    article_ref=canonical_ref,
                    content=content_raw,
                    valid_from=clause_valid_from,
                    valid_until=clause_valid_until,
                    cross_references=merged_refs,
                    section_path=raw_clause.get("section_path"),
                )
            )
        except (DomainError, ValidationError) as exc:
            raise LegalDocumentParseError(
                f"Invalid clause at index {idx} in {source_doc!r}: {exc}"
            ) from exc

    try:
        return ParsedLegalDocument(
            source_document=source_doc,
            norm_name=payload["norm_name"],
            source_type=source_type,
            hierarchy_level=hierarchy_level,
            default_valid_from=default_valid_from,
            default_valid_until=default_valid_until,
            clauses=parsed_clauses,
        )
    except (DomainError, ValidationError) as exc:
        if isinstance(exc, LegalDocumentParseError):
            raise
        raise LegalDocumentParseError(f"Invalid legal document {source_doc!r}: {exc}") from exc


def _parse_source_sync(source_path: str, workspace_root: Path | None) -> list[ParsedLegalDocument]:
    if not isinstance(source_path, str) or not source_path.strip():
        raise LegalDocumentParseError("source_path must be a non-empty string.")

    target = Path(source_path)
    if not target.exists():
        raise LegalDocumentParseError(f"Legal source path does not exist: {source_path!r}.")

    if target.is_file():
        return [_parse_single_yaml_file(target, workspace_root)]

    if target.is_dir():
        yaml_files = sorted(
            path
            for path in target.rglob("*")
            if path.is_file() and path.suffix.lower() in {".yaml", ".yml"}
        )
        if not yaml_files:
            raise LegalDocumentParseError(
                f"No .yaml/.yml legal source files found under directory {source_path!r}."
            )
        return [_parse_single_yaml_file(path, workspace_root) for path in yaml_files]

    raise LegalDocumentParseError(f"Unsupported legal source path: {source_path!r}.")


class YamlLegalDocumentParser:
    """Deterministic YAML parser implementing the LegalDocumentParser domain port."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self._workspace_root = workspace_root

    async def parse_source(self, source_path: str) -> list[ParsedLegalDocument]:
        """Parse a YAML legal file or directory asynchronously without LLM invocation."""
        return await asyncio.to_thread(_parse_source_sync, source_path, self._workspace_root)
