"""Application DTO package."""

from application.dtos.audit import RunComplianceAuditRequest
from application.dtos.ingestion import (
    IngestLegalDocumentsRequest,
    IngestLegalDocumentsResult,
    RunPrefilterScanRequest,
)

__all__ = [
    "IngestLegalDocumentsRequest",
    "IngestLegalDocumentsResult",
    "RunComplianceAuditRequest",
    "RunPrefilterScanRequest",
]
