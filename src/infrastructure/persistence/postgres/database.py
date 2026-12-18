"""Async PostgreSQL engine, session lifecycle, schema initialization, and health checks."""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final, Literal

from sqlalchemy import text
from sqlalchemy.engine.url import URL, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from domain.exceptions import AuditEngineError

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[4] / "scripts" / "init-db.sql"

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})
_TLS_ENABLE_MODES: Final[frozenset[str]] = frozenset({"require", "verify-ca", "verify-full"})
_TLS_DOWNGRADE_MODES: Final[frozenset[str]] = frozenset({"disable", "allow", "prefer"})
_SSL_PARAM_ENABLE: Final[frozenset[str]] = frozenset(
    {"require", "true", "1", "yes", "verify-ca", "verify-full"}
)
_SSL_PARAM_DISABLE: Final[frozenset[str]] = frozenset(
    {"disable", "false", "0", "no", "allow", "prefer"}
)


def _extract_all_query_values(raw_value: str | tuple[str, ...]) -> list[str]:
    if isinstance(raw_value, tuple):
        return [item.strip().lower() for item in raw_value]
    return [raw_value.strip().lower()]


def prepare_asyncpg_connection_config(
    database_url: str,
    *,
    environment: Literal["production", "development"] = "production",
) -> tuple[URL, dict[str, Any]]:
    """Normalize libpq TLS query parameters for asyncpg without leaking credentials."""
    try:
        parsed_url = make_url(database_url.strip())
    except (SQLAlchemyError, ValueError, TypeError):
        raise AuditEngineError("Invalid DATABASE_URL format.") from None

    if not parsed_url.drivername or not parsed_url.database:
        raise AuditEngineError("DATABASE_URL must specify a valid driver and database name.")

    sanitized_query: dict[str, str | tuple[str, ...]] = {}
    sslmode_values: list[str] = []
    ssl_param_values: list[str] = []

    for key, raw_val in parsed_url.query.items():
        lowered_key = key.lower()
        if lowered_key == "channel_binding":
            continue
        if lowered_key == "sslmode":
            sslmode_values.extend(_extract_all_query_values(raw_val))
            continue
        if lowered_key == "ssl":
            ssl_param_values.extend(_extract_all_query_values(raw_val))
            continue
        sanitized_query[key] = raw_val

    allowed_sslmodes = _TLS_ENABLE_MODES | _TLS_DOWNGRADE_MODES
    if any(mode not in allowed_sslmodes for mode in sslmode_values):
        raise AuditEngineError("Unsupported PostgreSQL sslmode parameter.")

    allowed_ssl_params = _SSL_PARAM_ENABLE | _SSL_PARAM_DISABLE
    if any(param not in allowed_ssl_params for param in ssl_param_values):
        raise AuditEngineError("Unsupported PostgreSQL ssl parameter.")

    wants_enable = any(mode in _TLS_ENABLE_MODES for mode in sslmode_values) or any(
        param in _SSL_PARAM_ENABLE for param in ssl_param_values
    )
    wants_disable = any(mode in _TLS_DOWNGRADE_MODES for mode in sslmode_values) or any(
        param in _SSL_PARAM_DISABLE for param in ssl_param_values
    )
    if wants_enable and wants_disable:
        raise AuditEngineError("Conflicting PostgreSQL TLS parameters in DATABASE_URL.")

    host = (parsed_url.host or "").strip("[]").lower()
    is_loopback = host in _LOOPBACK_HOSTS
    if wants_disable and environment == "production" and not is_loopback:
        raise AuditEngineError(
            "Insecure PostgreSQL TLS configuration is forbidden for non-loopback hosts "
            "in production."
        )

    connect_args: dict[str, Any] = {}
    if wants_enable:
        connect_args["ssl"] = ssl.create_default_context()

    return parsed_url.set(query=sanitized_query), connect_args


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

    def __init__(
        self,
        database_url: str,
        *,
        echo: bool = False,
        environment: Literal["production", "development"] = "production",
    ) -> None:
        clean_url, connect_args = prepare_asyncpg_connection_config(
            database_url,
            environment=environment,
        )
        self._engine: AsyncEngine = create_async_engine(
            clean_url,
            echo=echo,
            pool_pre_ping=True,
            connect_args=connect_args,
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
