"""Thin CLI entrypoint for local repository compliance auditing."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from datetime import date

from pydantic import ValidationError

from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.prefilter import ScanWarningCode
from domain.exceptions import DomainError
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.normative_repository import NormativeRepository
from domain.ports.repository_scanner import RepositoryScanner
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.config import (
    AuditEngineSettings,
    EmbeddingSettings,
    LLMSettings,
    ObservabilitySettings,
    PersistenceSettings,
    SecuritySettings,
)
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.observability.composite import build_telemetry_adapter
from infrastructure.observability.scrubber import pseudonymize_identifier, scrub_text
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository
from infrastructure.scanners.python_repository_scanner import LocalRepositoryScanner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clausecheck-audit",
        description="Run ClauseCheck compliance audit against a local Python repository.",
    )
    parser.add_argument(
        "--tenant-id",
        required=True,
        help="Tenant identifier matching ^[a-zA-Z0-9_-]{1,64}$.",
    )
    parser.add_argument(
        "--repo",
        required=True,
        help="Path to the target repository root directory.",
    )
    parser.add_argument(
        "--audit-date",
        default=None,
        help="Optional point-in-time ISO date (YYYY-MM-DD); defaults to current UTC date.",
    )
    parser.add_argument(
        "--approved-provider",
        action="append",
        default=None,
        dest="approved_providers",
        help="Authoritative tenant-approved AI provider slug (repeatable).",
    )
    parser.add_argument(
        "--force-llm",
        action="store_true",
        default=False,
        help="Bypass zero-cost pre-filter short-circuiting and invoke LLM audit.",
    )
    return parser


async def run_audit_cli(
    argv: Sequence[str] | None = None,
    *,
    scanner: RepositoryScanner | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    repository: NormativeRepository | None = None,
    auditor_llm: ComplianceAuditorLLM | None = None,
    telemetry: TelemetryPort | None = None,
    observability_settings: ObservabilitySettings | None = None,
) -> int:
    """Execute local compliance audit CLI and emit AuditReport JSON to stdout."""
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

        parsed_date: date | None = None
        if args.audit_date is not None:
            try:
                parsed_date = date.fromisoformat(args.audit_date)
            except ValueError:
                print(
                    f"Audit error: invalid --audit-date {args.audit_date!r} (expected YYYY-MM-DD).",
                    file=sys.stderr,
                )
                return 1

        engine_settings = AuditEngineSettings()
        active_scanner = scanner or LocalRepositoryScanner()
        active_embedder = embedding_provider or create_embedding_provider(EmbeddingSettings())
        active_llm = auditor_llm or create_auditor_llm(LLMSettings())

        if repository is None:
            db_manager = DatabaseManager(PersistenceSettings().database_url)
            active_repo: NormativeRepository = PostgresNormativeRepository(
                db_manager.session_factory
            )
        else:
            active_repo = repository

        audit_engine = LangGraphAuditEngine(
            embedding_provider=active_embedder,
            normative_repository=active_repo,
            auditor_llm=active_llm,
            max_queries=engine_settings.audit_max_queries,
            hybrid_search_limit=engine_settings.audit_hybrid_search_limit,
            max_retrieved_chunks=engine_settings.audit_max_retrieved_chunks,
            max_cross_ref_hops=engine_settings.audit_max_cross_ref_hops,
            max_citation_retries=engine_settings.audit_max_citation_retries,
            max_untrusted_chars=engine_settings.audit_max_untrusted_chars,
            max_code_chars=engine_settings.audit_max_code_chars,
            telemetry=active_telemetry,
        )
        use_case = RunComplianceAuditUseCase(
            audit_engine=audit_engine,
            local_scanner=active_scanner,
        )
        report = await use_case.execute(
            RunComplianceAuditRequest(
                tenant_id=args.tenant_id,
                audit_date=parsed_date,
                tenant_approved_providers=args.approved_providers,
                repository_path=args.repo,
                force_llm_audit=args.force_llm,
                surface="cli",
            )
        )
        if report.prefilter_assessment is not None:
            ast_warnings = [
                w
                for w in report.prefilter_assessment.warnings
                if w.code == ScanWarningCode.SYNTAX_ERROR
            ]
            if ast_warnings:
                tenant_hash = pseudonymize_identifier(
                    args.tenant_id, hmac_key=hmac_key, fallback="global"
                )
                telemetry_port.record_security_event(event_type="ast_dos", amount=len(ast_warnings))
                telemetry_port.emit_security_audit(
                    SecurityAuditEvent(
                        event_type="security.app.ast_dos",
                        severity="MEDIUM",
                        surface="cli",
                        tenant_hash=tenant_hash,
                        target_resource="LocalRepositoryScanner",
                        outcome="BLOCKED",
                        metadata={"warning_count": len(ast_warnings)},
                    )
                )
        print(report.model_dump_json(indent=2))
        return 0
    except (DomainError, ValidationError) as exc:
        if active_telemetry is not None:
            active_telemetry.capture_exception(exc)
        print(f"Audit error: {scrub_text(str(exc))}", file=sys.stderr)
        return 1
    finally:
        if active_telemetry is not None:
            active_telemetry.flush()
            active_telemetry.shutdown()
        if db_manager is not None:
            await db_manager.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint wrapper."""
    return asyncio.run(run_audit_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
