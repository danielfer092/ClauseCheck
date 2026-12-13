"""Domain port interface for 768-dimensional embedding generation."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Asynchronous provider contract emitting validated 768-dim float embeddings."""

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Generate one 768-dimensional finite float vector per input text."""
        ...

    async def embed_query(self, text: str) -> list[float]:
        """Generate a single 768-dimensional finite float vector for a search query."""
        ...
