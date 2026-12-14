"""Async PostgreSQL engine, session lifecycle, schema initialization, and health checks."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[4] / "scripts" / "init-db.sql"


def _split_sql_statements(sql_script: str) -> list[str]:
    """Strip single-line comments and split SQL on ';' outside dollar-quoted or string blocks."""
    cleaned_lines = [line for line in sql_script.splitlines() if not line.lstrip().startswith("--")]
    cleaned = "\n".join(cleaned_lines)

    statements: list[str] = []
    current: list[str] = []
    in_dollar_quote = False
    in_single_quote = False
    index = 0
    length = len(cleaned)

    while index < length:
        if not in_single_quote and cleaned[index : index + 2] == "$$":
            in_dollar_quote = not in_dollar_quote
            current.append("$$")
            index += 2
            continue

        ch = cleaned[index]
        if not in_dollar_quote and ch == "'":
            if in_single_quote and index + 1 < length and cleaned[index + 1] == "'":
                current.append("''")
                index += 2
                continue
            in_single_quote = not in_single_quote
            current.append(ch)
            index += 1
            continue

        if ch == ";" and not in_dollar_quote and not in_single_quote:
            stmt = "".join(current).strip()
            if stmt:
                statements.append(stmt)
            current = []
            index += 1
            continue

        current.append(ch)
        index += 1

    trailing = "".join(current).strip()
    if trailing:
        statements.append(trailing)
    return statements


class DatabaseManager:
    """Manages async SQLAlchemy engine, sessions, schema initialization, and health checks."""

    def __init__(self, database_url: str, *, echo: bool = False) -> None:
        self._engine: AsyncEngine = create_async_engine(
            database_url,
            echo=echo,
            pool_pre_ping=True,
        )
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
        )

    @property
    def engine(self) -> AsyncEngine:
        """Return the underlying AsyncEngine."""
        return self._engine

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        """Return the configured async session maker."""
        return self._session_factory

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield an AsyncSession and guarantee clean closure."""
        async with self._session_factory() as session:
            yield session

    async def init_schema(self, schema_path: Path = DEFAULT_SCHEMA_PATH) -> None:
        """Execute idempotent PostgreSQL + pgvector DDL statements."""
        sql_script = await asyncio.to_thread(schema_path.read_text, encoding="utf-8")
        statements = _split_sql_statements(sql_script)
        async with self._engine.begin() as conn:
            for statement in statements:
                await conn.execute(text(statement))

    async def health_check(self) -> bool:
        """Verify PostgreSQL connectivity and that the pgvector extension is active."""
        try:
            async with self._engine.connect() as conn:
                ping = await conn.execute(text("SELECT 1"))
                if ping.scalar() != 1:
                    return False
                ext = await conn.execute(
                    text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")
                )
                return ext.scalar() == 1
        except (SQLAlchemyError, OSError):
            return False

    async def dispose(self) -> None:
        """Dispose all pooled connections cleanly."""
        await self._engine.dispose()
