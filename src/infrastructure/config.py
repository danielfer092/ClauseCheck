"""Infrastructure configuration loaded from environment variables."""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from domain.entities.normative_chunk import EMBEDDING_DIMENSION
from domain.exceptions import EmbeddingDimensionError, LLMProviderError


def validate_http_base_url(value: str, *, setting_name: str = "ollama_base_url") -> str:
    """Validate that a service base URL uses http or https with a non-empty hostname."""
    cleaned = value.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise LLMProviderError(
            f"{setting_name} must use an http or https URL with a valid hostname."
        )
    return cleaned


class PersistenceSettings(BaseSettings):
    """Typed PostgreSQL + pgvector settings for infrastructure adapters."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    database_url: str = "postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db"
    embedding_dimension: int = EMBEDDING_DIMENSION

    @field_validator("embedding_dimension")
    @classmethod
    def _validate_embedding_dimension(cls, value: int) -> int:
        if value != EMBEDDING_DIMENSION:
            raise EmbeddingDimensionError(
                f"Configured embedding_dimension must be {EMBEDDING_DIMENSION}, got {value}."
            )
        return value


class EmbeddingSettings(BaseSettings):
    """Typed embedding provider settings enforcing fixed 768-dimensional vectors."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    llm_provider: Literal["gemini", "ollama"] = "gemini"
    google_api_key: SecretStr | None = None
    embedding_model: str = "gemini-embedding-001"
    embedding_dimension: int = EMBEDDING_DIMENSION
    ollama_base_url: str = "http://localhost:11434"
    embedding_batch_size: int = 50
    embedding_max_retries: int = 3

    @field_validator("ollama_base_url")
    @classmethod
    def _validate_ollama_url(cls, value: str) -> str:
        return validate_http_base_url(value, setting_name="ollama_base_url")

    @field_validator("embedding_dimension")
    @classmethod
    def _validate_embedding_dimension(cls, value: int) -> int:
        if value != EMBEDDING_DIMENSION:
            raise EmbeddingDimensionError(
                f"Configured embedding_dimension must be {EMBEDDING_DIMENSION}, got {value}."
            )
        return value


class LLMSettings(BaseSettings):
    """Typed auditing LLM provider settings with deterministic defaults and URL validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    llm_provider: Literal["gemini", "ollama", "groq"] = "gemini"
    llm_model: str = "gemini-3.5-flash-lite"
    google_api_key: SecretStr | None = None
    groq_api_key: SecretStr | None = None
    ollama_base_url: str = "http://localhost:11434"
    llm_temperature: float = 0.0
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 3

    @field_validator("ollama_base_url")
    @classmethod
    def _validate_ollama_url(cls, value: str) -> str:
        return validate_http_base_url(value, setting_name="ollama_base_url")

    @field_validator("llm_temperature")
    @classmethod
    def _validate_temperature(cls, value: float) -> float:
        if value < 0.0 or value > 1.0:
            raise LLMProviderError("llm_temperature must be between 0.0 and 1.0.")
        return value

    @field_validator("llm_timeout_seconds")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        if value <= 0.0:
            raise LLMProviderError("llm_timeout_seconds must be > 0.")
        return value

    @field_validator("llm_max_retries")
    @classmethod
    def _validate_retries(cls, value: int) -> int:
        if value < 0:
            raise LLMProviderError("llm_max_retries must be >= 0.")
        return value


class AuditEngineSettings(BaseSettings):
    """Bounded operational limits for LangGraph retrieval, cross-refs, and HTTP payloads."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    audit_max_queries: int = Field(default=5, ge=1, le=20)
    audit_hybrid_search_limit: int = Field(default=8, ge=1, le=50)
    audit_max_retrieved_chunks: int = Field(default=20, ge=1, le=100)
    audit_max_cross_ref_hops: int = Field(default=1, ge=0, le=5)
    audit_max_citation_retries: int = Field(default=2, ge=0, le=5)
    audit_max_inline_files: int = Field(default=50, ge=1, le=500)
    audit_max_inline_file_bytes: int = Field(default=262_144, ge=1024, le=2_097_152)
    audit_max_inline_total_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    audit_max_untrusted_chars: int = Field(default=12_000, ge=500, le=100_000)
    audit_max_code_chars: int = Field(default=12_000, ge=500, le=100_000)


class SecuritySettings(BaseSettings):
    """Security-by-default environment separation, API-key auth, and rate-limit settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    environment: Literal["production", "development"] = "production"
    api_keys_json: SecretStr | None = Field(default=None, validation_alias="AUDIT_API_KEYS_JSON")
    allow_dev_unauthenticated: bool = False
    rate_limit_requests: int = Field(default=30, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
