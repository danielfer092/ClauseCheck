"""Application DTO package."""

from application.dtos.ingestion import (
    IngestLegalDocumentsRequest,
    IngestLegalDocumentsResult,
    RunPrefilterScanRequest,
)

__all__ = [
    "IngestLegalDocumentsRequest",
    "IngestLegalDocumentsResult",
    "RunPrefilterScanRequest",
]
