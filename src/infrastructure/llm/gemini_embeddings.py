"""Gemini 768-dimensional EmbeddingProvider adapter using langchain-google-genai."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from langchain_google_genai import GoogleGenerativeAIEmbeddings
from pydantic import SecretStr
from tenacity import (
    AsyncRetrying,
    retry_if_not_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from domain.entities.normative_chunk import EMBEDDING_DIMENSION, validate_embedding_vector
from domain.exceptions import EmbeddingDimensionError, EmbeddingProviderError
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter


class _GeminiClientProtocol(Protocol):
    async def aembed_documents(
        self,
        texts: list[str],
        *,
        batch_size: int = 100,
        task_type: str | None = None,
        titles: list[str] | None = None,
        output_dimensionality: int | None = None,
    ) -> list[list[float]]: ...

    async def aembed_query(
        self,
        text: str,
        *,
        task_type: str | None = None,
        title: str | None = None,
        output_dimensionality: int | None = None,
    ) -> list[float]: ...


class GeminiEmbeddingProvider:
    """Async Gemini embedding adapter enforcing output_dimensionality=768 and tenacity retries."""

    def __init__(
        self,
        *,
        model: str = "gemini-embedding-001",
        api_key: str | SecretStr | None = None,
        batch_size: int = 50,
        max_retries: int = 3,
        retry_min_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        client: _GeminiClientProtocol | None = None,
        rate_limiter: AsyncOutboundRateLimiter | None = None,
    ) -> None:
        if batch_size < 1:
            raise EmbeddingProviderError("embedding_batch_size must be >= 1.")
        self._batch_size = batch_size
        self._max_retries = max(0, max_retries)
        self._retry_min_seconds = retry_min_seconds
        self._retry_max_seconds = retry_max_seconds
        self._rate_limiter = rate_limiter

        if client is not None:
            self._client: _GeminiClientProtocol = client
            return

        secret_value = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        clean_key = secret_value.strip() if isinstance(secret_value, str) else ""
        if not clean_key:
            raise EmbeddingProviderError("GOOGLE_API_KEY is required when LLM_PROVIDER='gemini'.")

        self._client = GoogleGenerativeAIEmbeddings(
            model=model,
            api_key=SecretStr(clean_key),
            output_dimensionality=EMBEDDING_DIMENSION,
        )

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

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed a sequence of normative texts in batches with strict 768-dim validation."""
        if not texts:
            return []

        text_list = list(texts)
        all_vectors: list[list[float]] = []

        for start in range(0, len(text_list), self._batch_size):
            batch = text_list[start : start + self._batch_size]
            try:
                raw_vectors = await self._embed_batch_with_retry(batch)
            except (EmbeddingDimensionError, EmbeddingProviderError):
                raise
            except Exception as exc:
                raise EmbeddingProviderError(
                    f"Gemini embedding batch failed after retries: {type(exc).__name__}."
                ) from exc

            if len(raw_vectors) != len(batch):
                raise EmbeddingDimensionError(
                    f"Gemini returned {len(raw_vectors)} vectors for batch of {len(batch)} texts."
                )
            for vector in raw_vectors:
                all_vectors.append(validate_embedding_vector(vector))

        return all_vectors

    async def _embed_batch_with_retry(self, batch: list[str]) -> list[list[float]]:
        async def _call() -> list[list[float]]:
            return await self._client.aembed_documents(
                batch,
                batch_size=len(batch),
                task_type="RETRIEVAL_DOCUMENT",
                output_dimensionality=EMBEDDING_DIMENSION,
            )

        if self._rate_limiter is not None:
            return await self._rate_limiter.execute(
                _call,
                non_retryable=(EmbeddingDimensionError, EmbeddingProviderError),
            )
        async for attempt in self._retrying():
            with attempt:
                return await _call()
        raise EmbeddingProviderError("Gemini embedding retry loop terminated unexpectedly.")

    async def embed_query(self, text: str) -> list[float]:
        """Embed a single query text with strict 768-dim validation."""

        async def _call() -> list[float]:
            raw_vector = await self._client.aembed_query(
                text,
                task_type="RETRIEVAL_QUERY",
                output_dimensionality=EMBEDDING_DIMENSION,
            )
            return validate_embedding_vector(raw_vector)

        try:
            if self._rate_limiter is not None:
                return await self._rate_limiter.execute(
                    _call,
                    non_retryable=(EmbeddingDimensionError, EmbeddingProviderError),
                )
            async for attempt in self._retrying():
                with attempt:
                    return await _call()
        except (EmbeddingDimensionError, EmbeddingProviderError):
            raise
        except Exception as exc:
            raise EmbeddingProviderError(
                f"Gemini query embedding failed after retries: {type(exc).__name__}."
            ) from exc
        raise EmbeddingProviderError("Gemini query embedding retry loop terminated unexpectedly.")
