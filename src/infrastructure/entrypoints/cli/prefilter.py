"""CLI entrypoint for zero-cost static repository pre-filter scanning."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence

from application.dtos.ingestion import RunPrefilterScanRequest
from application.use_cases.run_prefilter_scan import RunPrefilterScanUseCase
from domain.exceptions import DomainError
from domain.ports.repository_scanner import RepositoryScanner
from infrastructure.scanners.python_repository_scanner import LocalRepositoryScanner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clausecheck-prefilter",
        description="Run zero-cost static AST & manifest pre-filter on a Python repository.",
    )
    parser.add_argument(
        "--repo",
        required=True,
        help="Path to the target repository root directory.",
    )
    parser.add_argument(
        "--approved-provider",
        action="append",
        default=None,
        dest="approved_providers",
        help="Authoritative tenant-approved AI provider slug (repeatable).",
    )
    return parser


async def run_prefilter_cli(
    argv: Sequence[str] | None = None,
    *,
    scanner: RepositoryScanner | None = None,
) -> int:
    """Execute static pre-filter scan and emit PrefilterAssessment JSON to stdout."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        active_scanner = scanner or LocalRepositoryScanner()
        use_case = RunPrefilterScanUseCase(scanner=active_scanner)
        assessment = await use_case.execute(
            RunPrefilterScanRequest(
                repository_path=args.repo,
                tenant_approved_providers=args.approved_providers,
            )
        )
        print(assessment.model_dump_json(indent=2))
        return 0
    except DomainError as exc:
        print(f"Pre-filter error: {exc}", file=sys.stderr)
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint wrapper."""
    return asyncio.run(run_prefilter_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
