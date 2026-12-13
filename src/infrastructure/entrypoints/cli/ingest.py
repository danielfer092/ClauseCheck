"""CLI entrypoint for idempotent multi-tenant legal document ingestion."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.exceptions import DomainError
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.legal_document_parser import LegalDocumentParser
from domain.ports.normative_repository import NormativeRepository
from infrastructure.config import EmbeddingSettings, PersistenceSettings
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.llm.factory import create_embedding_provider
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clausecheck-ingest",
        description="Ingest structured YAML regulatory documents into PostgreSQL + pgvector.",
    )
    parser.add_argument(
        "--source",
        required=True,
        help="Path to a YAML regulatory document or directory of YAML files.",
    )
    parser.add_argument(
        "--tenant-id",
        default=None,
        help="Target tenant ID (required for internal_policy; omitted or 'global' for public_law).",
    )
    return parser


async def run_ingest_cli(
    argv: Sequence[str] | None = None,
    *,
    parser_adapter: LegalDocumentParser | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    repository: NormativeRepository | None = None,
) -> int:
    """Execute legal document ingestion CLI and emit JSON summary to stdout."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    db_manager: DatabaseManager | None = None

    try:
        active_parser = parser_adapter or YamlLegalDocumentParser(workspace_root=Path.cwd())
        active_embedder = embedding_provider or create_embedding_provider(EmbeddingSettings())

        if repository is None:
            db_manager = DatabaseManager(PersistenceSettings().database_url)
            await db_manager.init_schema()
            active_repo: NormativeRepository = PostgresNormativeRepository(
                db_manager.session_factory
            )
        else:
            active_repo = repository

        use_case = IngestLegalDocumentsUseCase(
            parser=active_parser,
            embedding_provider=active_embedder,
            repository=active_repo,
        )
        result = await use_case.execute(
            IngestLegalDocumentsRequest(source_path=args.source, tenant_id=args.tenant_id)
        )
        print(result.model_dump_json(indent=2))
        return 0
    except DomainError as exc:
        print(f"Ingestion error: {exc}", file=sys.stderr)
        return 1
    finally:
        if db_manager is not None:
            await db_manager.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint wrapper."""
    return asyncio.run(run_ingest_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
