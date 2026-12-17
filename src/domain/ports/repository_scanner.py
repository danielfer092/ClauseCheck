"""Domain port interface for zero-cost static repository scanning."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from domain.entities.audit import InlineRepositoryPayload
from domain.entities.prefilter import RepositoryScanSnapshot


@runtime_checkable
class RepositoryScanner(Protocol):
    """Asynchronous zero-cost static scanner for target software repositories."""

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        """Statically inspect Python AST, manifests, env templates, and intent docs."""
        ...


@runtime_checkable
class InlineArtifactScanner(Protocol):
    """Asynchronous static scanner for bounded in-memory repository payloads (zero disk I/O)."""

    async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
        """Analyze inline Python AST, manifests, and env templates without filesystem access."""
        ...


@runtime_checkable
class SourceExcerptExtractor(Protocol):
    """Asynchronous bounded local source excerpt reader for --force-llm fallback audits."""

    async def extract_fallback_excerpts(
        self,
        repository_path: str,
        *,
        max_files: int = 15,
        max_chars_per_file: int = 4_000,
        max_total_chars: int = 12_000,
    ) -> list[tuple[str, str]]:
        """Extract prioritized, bounded, secret-free source excerpts for LLM inspection."""
        ...
