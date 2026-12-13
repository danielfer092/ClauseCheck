"""Integration test fixtures for PostgreSQL 16 + pgvector."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from sqlalchemy import text

from infrastructure.config import PersistenceSettings
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository


@pytest.fixture
async def db_manager() -> AsyncIterator[DatabaseManager]:
    """Provide a clean, initialized DatabaseManager for each integration test."""
    settings = PersistenceSettings()
    manager = DatabaseManager(settings.database_url)
    if not await manager.health_check():
        await manager.dispose()
        pytest.skip("PostgreSQL 16 + pgvector is not reachable for integration tests.")

    await manager.init_schema()
    async with manager.engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE normative_chunks"))

    try:
        yield manager
    finally:
        async with manager.engine.begin() as conn:
            await conn.execute(text("TRUNCATE TABLE normative_chunks"))
        await manager.dispose()


@pytest.fixture
async def repository(db_manager: DatabaseManager) -> PostgresNormativeRepository:
    """Provide a PostgresNormativeRepository bound to the test DatabaseManager."""
    return PostgresNormativeRepository(db_manager.session_factory)
