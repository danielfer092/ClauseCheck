"""Deterministic citation verification domain service."""

from __future__ import annotations

from collections.abc import Sequence

from domain.entities.audit_finding import AuditFinding
from domain.entities.normative_chunk import NormativeChunk
from domain.exceptions import UnverifiedCitationError


def verify_finding_citation(
    finding: AuditFinding,
    retrieved_chunks: Sequence[NormativeChunk],
) -> AuditFinding:
    """Deterministically verify an AuditFinding against retrieved NormativeChunks."""
    if finding.chunk_id is None or finding.version_date is None:
        raise UnverifiedCitationError(
            "AuditFinding must specify chunk_id and version_date before citation verification."
        )

    for chunk in retrieved_chunks:
        if (
            chunk.id == finding.chunk_id
            and chunk.article_ref == finding.violated_clause_ref
            and chunk.valid_from == finding.version_date
        ):
            return finding.model_copy(update={"citation_verified": True})

    raise UnverifiedCitationError(
        f"Citation ({finding.chunk_id}, {finding.violated_clause_ref}, {finding.version_date}) "
        "does not match any retrieved NormativeChunk."
    )
