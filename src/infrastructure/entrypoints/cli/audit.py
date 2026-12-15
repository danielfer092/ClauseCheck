"""Thin CLI entrypoint for local repository compliance auditing."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Final, cast

from pydantic import ValidationError

from application.dtos.artifacts import GenerateComplianceArtifactsRequest
from application.dtos.audit import RunComplianceAuditRequest
from application.use_cases.generate_compliance_artifacts import GenerateComplianceArtifactsUseCase
from application.use_cases.run_compliance_audit import RunComplianceAuditUseCase
from domain.entities.artifacts import RiskGateThreshold
from domain.entities.prefilter import ScanWarningCode
from domain.exceptions import ArtifactExportError, DomainError
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.normative_repository import NormativeRepository
from domain.ports.repository_scanner import RepositoryScanner
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from domain.services.artifact_sanitizer import evaluate_risk_gate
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
from infrastructure.observability.scrubber import (
    DefaultTextScrubber,
    pseudonymize_identifier,
    scrub_text,
)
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
    parser.add_argument(
        "--sarif-out",
        default=None,
        help="Optional output file path for OASIS SARIF v2.1.0 JSON.",
    )
    parser.add_argument(
        "--model-card-out",
        default=None,
        help="Optional output file path for grounded Model Card Markdown.",
    )
    parser.add_argument(
        "--transparency-notice-out",
        default=None,
        help="Optional output file path for EU AI Act Art. 50 Transparency Notice Markdown.",
    )
    parser.add_argument(
        "--pr-comment-out",
        default=None,
        help="Optional output file path for idempotent PR summary Markdown.",
    )
    parser.add_argument(
        "--fail-on-risk",
        choices=["UNACCEPTABLE", "HIGH", "LIMITED", "NONE"],
        default="NONE",
        help="Fail-closed CI gate threshold returning exit code 2 after writing artifacts.",
    )
    return parser


_OUTPUT_PATH_CONTROL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


def _validate_cli_output_path(raw_path: str | None, flag_name: str) -> Path | None:
    if raw_path is None:
        return None
    if _OUTPUT_PATH_CONTROL_RE.search(raw_path) or not raw_path.strip():
        raise ArtifactExportError(
            f"Invalid output path for {flag_name}: empty or contains control characters."
        )
    return Path(raw_path.strip())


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

        sarif_path = _validate_cli_output_path(args.sarif_out, "--sarif-out")
        model_card_path = _validate_cli_output_path(args.model_card_out, "--model-card-out")
        transparency_path = _validate_cli_output_path(
            args.transparency_notice_out, "--transparency-notice-out"
        )
        pr_comment_path = _validate_cli_output_path(args.pr_comment_out, "--pr-comment-out")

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
        if any((sarif_path, model_card_path, transparency_path, pr_comment_path)):
            bundle = GenerateComplianceArtifactsUseCase(
                text_scrubber=DefaultTextScrubber()
            ).execute(
                GenerateComplianceArtifactsRequest(
                    audit_report=report,
                    include_sarif=sarif_path is not None,
                    include_model_card=model_card_path is not None,
                    include_transparency_notice=transparency_path is not None,
                    include_pr_summary=pr_comment_path is not None,
                )
            )
            if sarif_path is not None and bundle.sarif_report is not None:
                sarif_path.parent.mkdir(parents=True, exist_ok=True)
                sarif_path.write_text(json.dumps(bundle.sarif_report, indent=2), encoding="utf-8")
            if model_card_path is not None and bundle.model_card_markdown is not None:
                model_card_path.parent.mkdir(parents=True, exist_ok=True)
                model_card_path.write_text(bundle.model_card_markdown, encoding="utf-8")
            if transparency_path is not None and bundle.transparency_notice_markdown is not None:
                transparency_path.parent.mkdir(parents=True, exist_ok=True)
                transparency_path.write_text(bundle.transparency_notice_markdown, encoding="utf-8")
            if pr_comment_path is not None and bundle.pr_summary_markdown is not None:
                pr_comment_path.parent.mkdir(parents=True, exist_ok=True)
                pr_comment_path.write_text(bundle.pr_summary_markdown, encoding="utf-8")

        print(report.model_dump_json(indent=2))
        gate_threshold = cast(RiskGateThreshold, args.fail_on_risk)
        if evaluate_risk_gate(report, gate_threshold):
            return 2
        return 0
    except (DomainError, ValidationError, OSError) as exc:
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
