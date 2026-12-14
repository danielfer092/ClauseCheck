"""CLI entrypoint for idempotent multi-tenant legal document ingestion."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from application.dtos.ingestion import IngestLegalDocumentsRequest
from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from domain.exceptions import DomainError
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.legal_document_parser import LegalDocumentParser
from domain.ports.normative_repository import NormativeRepository
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.config import (
    EmbeddingSettings,
    ObservabilitySettings,
    PersistenceSettings,
    SecuritySettings,
)
from infrastructure.ingestion.yaml_legal_parser import YamlLegalDocumentParser
from infrastructure.llm.factory import create_embedding_provider
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.scrubber import pseudonymize_identifier, scrub_text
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
    telemetry: TelemetryPort | None = None,
    observability_settings: ObservabilitySettings | None = None,
) -> int:
    """Execute legal document ingestion CLI and emit JSON summary to stdout."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    db_manager: DatabaseManager | None = None
    active_telemetry: TelemetryPort | None = telemetry

    try:
        active_obs = observability_settings or ObservabilitySettings()
        if active_telemetry is None:
            active_telemetry = build_telemetry_adapter(
                active_obs,
                environment=SecuritySettings().environment,
            )
        telemetry_port = active_telemetry
        hmac_key = (
            active_obs.observability_hmac_key if active_obs.observability_hash_tenant_id else None
        )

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
        tenant_hash = pseudonymize_identifier(args.tenant_id, hmac_key=hmac_key, fallback="global")
        telemetry_port.record_security_event(event_type="admin_change")
        telemetry_port.emit_security_audit(
            SecurityAuditEvent(
                event_type="admin.corpus.ingested",
                severity="MEDIUM",
                surface="cli",
                tenant_hash=tenant_hash,
                target_resource="normative_chunks",
                outcome="SUCCESS",
                metadata={
                    "documents_processed": result.documents_processed,
                    "chunks_persisted": result.chunks_persisted,
                    "norm_count": len(result.norm_names),
                },
            )
        )
        print(result.model_dump_json(indent=2))
        return 0
    except (DomainError, ValidationError) as exc:
        if active_telemetry is not None:
            active_telemetry.capture_exception(exc)
        print(f"Ingestion error: {scrub_text(str(exc))}", file=sys.stderr)
        return 1
    finally:
        if active_telemetry is not None:
            active_telemetry.flush()
            active_telemetry.shutdown()
        if db_manager is not None:
            await db_manager.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint wrapper."""
    return asyncio.run(run_ingest_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
