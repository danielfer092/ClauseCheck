"""Factory for constructing the configured 768-dim EmbeddingProvider adapter."""

from __future__ import annotations

from domain.exceptions import EmbeddingProviderError
from domain.ports.embedding_provider import EmbeddingProvider
from infrastructure.config import EmbeddingSettings
from infrastructure.llm.gemini_embeddings import GeminiEmbeddingProvider
from infrastructure.llm.ollama_embeddings import OllamaEmbeddingProvider


def create_embedding_provider(settings: EmbeddingSettings) -> EmbeddingProvider:
    """Instantiate the configured EmbeddingProvider (Gemini or local Ollama)."""
    if settings.llm_provider == "gemini":
        return GeminiEmbeddingProvider(
            model=settings.embedding_model,
            api_key=settings.google_api_key,
            batch_size=settings.embedding_batch_size,
            max_retries=settings.embedding_max_retries,
        )
    if settings.llm_provider == "ollama":
        return OllamaEmbeddingProvider(
            base_url=settings.ollama_base_url,
            model=settings.embedding_model,
            batch_size=settings.embedding_batch_size,
            max_retries=settings.embedding_max_retries,
        )
    raise EmbeddingProviderError(f"Unsupported embedding provider: {settings.llm_provider!r}.")
