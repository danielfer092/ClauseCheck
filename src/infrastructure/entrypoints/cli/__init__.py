"""CLI entrypoints package."""

from infrastructure.entrypoints.cli.ingest import main as ingest_main
from infrastructure.entrypoints.cli.ingest import run_ingest_cli
from infrastructure.entrypoints.cli.prefilter import main as prefilter_main
from infrastructure.entrypoints.cli.prefilter import run_prefilter_cli

__all__ = [
    "ingest_main",
    "prefilter_main",
    "run_ingest_cli",
    "run_prefilter_cli",
]
