"""Infrastructure configuration loaded from environment variables."""

from __future__ import annotations

from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from domain.entities.normative_chunk import EMBEDDING_DIMENSION
from domain.exceptions import EmbeddingDimensionError


class PersistenceSettings(BaseSettings):
    """Typed PostgreSQL + pgvector settings for infrastructure adapters."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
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
    )

    llm_provider: Literal["gemini", "ollama"] = "gemini"
    google_api_key: SecretStr | None = None
    embedding_model: str = "gemini-embedding-001"
    embedding_dimension: int = EMBEDDING_DIMENSION
    ollama_base_url: str = "http://localhost:11434"
    embedding_batch_size: int = 50
    embedding_max_retries: int = 3

    @field_validator("embedding_dimension")
    @classmethod
    def _validate_embedding_dimension(cls, value: int) -> int:
        if value != EMBEDDING_DIMENSION:
            raise EmbeddingDimensionError(
                f"Configured embedding_dimension must be {EMBEDDING_DIMENSION}, got {value}."
            )
        return value
