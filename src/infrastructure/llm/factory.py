"""Factories for constructing 768-dim EmbeddingProvider and ComplianceAuditorLLM adapters."""

from __future__ import annotations

from domain.exceptions import EmbeddingProviderError, LLMProviderError
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from domain.ports.embedding_provider import EmbeddingProvider
from infrastructure.config import EmbeddingSettings, LLMSettings
from infrastructure.llm.gemini_auditor import GeminiComplianceAuditorLLM
from infrastructure.llm.gemini_embeddings import GeminiEmbeddingProvider
from infrastructure.llm.groq_auditor import GroqComplianceAuditorLLM
from infrastructure.llm.ollama_auditor import OllamaComplianceAuditorLLM
from infrastructure.llm.ollama_embeddings import OllamaEmbeddingProvider
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter, OutboundRateLimiterConfig


def create_embedding_provider(settings: EmbeddingSettings) -> EmbeddingProvider:
    """Instantiate the configured EmbeddingProvider (Gemini or local Ollama)."""
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(
            rpm_limit=settings.embedding_rpm_limit,
            burst_capacity=settings.embedding_burst_capacity,
            max_retries=settings.embedding_max_retries,
            base_backoff_seconds=settings.embedding_backoff_base_seconds,
            max_backoff_seconds=settings.embedding_backoff_max_seconds,
            jitter_ratio=settings.embedding_backoff_jitter_ratio,
        )
    )
    if settings.llm_provider == "gemini":
        return GeminiEmbeddingProvider(
            model=settings.embedding_model,
            api_key=settings.google_api_key,
            batch_size=settings.embedding_batch_size,
            max_retries=settings.embedding_max_retries,
            rate_limiter=limiter,
        )
    if settings.llm_provider == "ollama":
        return OllamaEmbeddingProvider(
            base_url=settings.ollama_base_url,
            model=settings.embedding_model,
            batch_size=settings.embedding_batch_size,
            max_retries=settings.embedding_max_retries,
            rate_limiter=limiter,
        )
    raise EmbeddingProviderError(f"Unsupported embedding provider: {settings.llm_provider!r}.")


def create_auditor_llm(settings: LLMSettings) -> ComplianceAuditorLLM:
    """Instantiate the configured ComplianceAuditorLLM (Gemini, Ollama, or Groq)."""
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(
            rpm_limit=settings.llm_rpm_limit,
            burst_capacity=settings.llm_burst_capacity,
            max_retries=settings.llm_max_retries,
            base_backoff_seconds=settings.llm_backoff_base_seconds,
            max_backoff_seconds=settings.llm_backoff_max_seconds,
            jitter_ratio=settings.llm_backoff_jitter_ratio,
        )
    )
    if settings.llm_provider == "gemini":
        return GeminiComplianceAuditorLLM(
            model=settings.llm_model,
            api_key=settings.google_api_key,
            temperature=settings.llm_temperature,
            timeout_seconds=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            rate_limiter=limiter,
        )
    if settings.llm_provider == "ollama":
        return OllamaComplianceAuditorLLM(
            base_url=settings.ollama_base_url,
            model=settings.llm_model,
            temperature=settings.llm_temperature,
            timeout_seconds=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            rate_limiter=limiter,
        )
    if settings.llm_provider == "groq":
        return GroqComplianceAuditorLLM(
            api_key=settings.groq_api_key,
            model=settings.llm_model,
            temperature=settings.llm_temperature,
            timeout_seconds=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            rate_limiter=limiter,
        )
    raise LLMProviderError(f"Unsupported auditor LLM provider: {settings.llm_provider!r}.")
