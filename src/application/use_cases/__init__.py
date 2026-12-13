"""Application use cases package."""

from application.use_cases.ingest_legal_documents import IngestLegalDocumentsUseCase
from application.use_cases.run_prefilter_scan import RunPrefilterScanUseCase

__all__ = [
    "IngestLegalDocumentsUseCase",
    "RunPrefilterScanUseCase",
]
