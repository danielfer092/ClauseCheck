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
