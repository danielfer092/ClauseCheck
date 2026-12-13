"""PostgreSQL + pgvector persistence adapter package."""

from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.models import Base, NormativeChunkModel
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository

__all__ = [
    "Base",
    "DatabaseManager",
    "NormativeChunkModel",
    "PostgresNormativeRepository",
]
