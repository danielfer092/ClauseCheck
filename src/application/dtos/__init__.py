"""Application DTO package."""

from application.dtos.artifacts import (
    GenerateComplianceArtifactsRequest,
    QueryNormativeCorpusRequest,
    QueryNormativeCorpusResponse,
)
from application.dtos.audit import RunComplianceAuditRequest
from application.dtos.ingestion import (
    IngestLegalDocumentsRequest,
    IngestLegalDocumentsResult,
    RunPrefilterScanRequest,
)

__all__ = [
    "GenerateComplianceArtifactsRequest",
    "IngestLegalDocumentsRequest",
    "IngestLegalDocumentsResult",
    "QueryNormativeCorpusRequest",
    "QueryNormativeCorpusResponse",
    "RunComplianceAuditRequest",
    "RunPrefilterScanRequest",
]
