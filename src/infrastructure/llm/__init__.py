"""LLM and embedding infrastructure adapters."""

from infrastructure.llm.factory import create_embedding_provider
from infrastructure.llm.gemini_embeddings import GeminiEmbeddingProvider
from infrastructure.llm.ollama_embeddings import OllamaEmbeddingProvider

__all__ = [
    "GeminiEmbeddingProvider",
    "OllamaEmbeddingProvider",
    "create_embedding_provider",
]
