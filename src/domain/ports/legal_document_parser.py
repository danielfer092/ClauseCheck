"""Domain port interface for deterministic structured legal document parsing."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from domain.entities.legal_document import ParsedLegalDocument


@runtime_checkable
class LegalDocumentParser(Protocol):
    """Asynchronous parser turning regulatory source paths into ParsedLegalDocuments."""

    async def parse_source(self, source_path: str) -> list[ParsedLegalDocument]:
        """Parse a structured legal file or directory into validated ParsedLegalDocument records."""
        ...
