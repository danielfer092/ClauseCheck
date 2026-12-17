"""Local Ollama 768-dimensional EmbeddingProvider adapter via httpx."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_not_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from domain.entities.normative_chunk import validate_embedding_vector
from domain.exceptions import EmbeddingDimensionError, EmbeddingProviderError
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter


class OllamaEmbeddingProvider:
    """Async Ollama HTTP embedding adapter enforcing strict 768-dim validation."""

    def __init__(
        self,
        *,
        base_url: str = "http://localhost:11434",
        model: str = "nomic-embed-text",
        batch_size: int = 50,
        max_retries: int = 3,
        retry_min_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_limiter: AsyncOutboundRateLimiter | None = None,
    ) -> None:
        if batch_size < 1:
            raise EmbeddingProviderError("embedding_batch_size must be >= 1.")
        clean_url = base_url.strip().rstrip("/")
        if not clean_url:
            raise EmbeddingProviderError("OLLAMA_BASE_URL must be non-empty.")
        self._base_url = clean_url
        self._model = model
        self._batch_size = batch_size
        self._max_retries = max(0, max_retries)
        self._retry_min_seconds = retry_min_seconds
        self._retry_max_seconds = retry_max_seconds
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._rate_limiter = rate_limiter

    def _retrying(self) -> AsyncRetrying:
        return AsyncRetrying(
            stop=stop_after_attempt(self._max_retries + 1),
            wait=wait_exponential(
                min=self._retry_min_seconds,
                max=self._retry_max_seconds,
            ),
            retry=retry_if_not_exception_type((EmbeddingDimensionError, EmbeddingProviderError)),
            reraise=True,
        )

    async def _post_embed(self, inputs: list[str]) -> list[list[float]]:
        async with httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout_seconds,
            transport=self._transport,
        ) as client:

            async def _call() -> list[list[float]]:
                response = await client.post(
                    "/api/embed",
                    json={"model": self._model, "input": inputs},
                )
                response.raise_for_status()
                payload: Any = response.json()
                if not isinstance(payload, dict) or not isinstance(payload.get("embeddings"), list):
                    raise EmbeddingProviderError(
                        "Ollama /api/embed response missing 'embeddings' list."
                    )
                raw_embeddings: list[Any] = payload["embeddings"]
                if len(raw_embeddings) != len(inputs):
                    raise EmbeddingDimensionError(
                        f"Ollama returned {len(raw_embeddings)} vectors for {len(inputs)} inputs."
                    )
                return [validate_embedding_vector(vec) for vec in raw_embeddings]

            if self._rate_limiter is not None:
                return await self._rate_limiter.execute(
                    _call,
                    non_retryable=(EmbeddingDimensionError, EmbeddingProviderError),
                )
            async for attempt in self._retrying():
                with attempt:
                    return await _call()
        raise EmbeddingProviderError("Ollama embedding retry loop terminated unexpectedly.")

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed a sequence of texts via Ollama /api/embed with 768-dim validation."""
        if not texts:
            return []
        text_list = list(texts)
        results: list[list[float]] = []
        for start in range(0, len(text_list), self._batch_size):
            batch = text_list[start : start + self._batch_size]
            try:
                results.extend(await self._post_embed(batch))
            except (EmbeddingDimensionError, EmbeddingProviderError):
                raise
            except Exception as exc:
                raise EmbeddingProviderError(
                    f"Ollama embedding request failed: {type(exc).__name__}."
                ) from exc
        return results

    async def embed_query(self, text: str) -> list[float]:
        """Embed a single search query via Ollama /api/embed."""
        vectors = await self.embed_texts([text])
        return vectors[0]
