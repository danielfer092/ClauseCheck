"""Application request/response DTOs."""

from __future__ import annotations

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class IngestLegalDocumentsRequest(BaseModel):
    """Input parameters for idempotent multi-tenant legal corpus ingestion."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_path: str
    tenant_id: str | None = None


class IngestLegalDocumentsResult(BaseModel):
    """Summary returned after parsing, embedding, and upserting normative chunks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    documents_processed: int = Field(ge=0)
    chunks_parsed: int = Field(ge=0)
    chunks_persisted: int = Field(ge=0)
    persisted_chunk_ids: list[UUID] = Field(default_factory=list)
    norm_names: list[str] = Field(default_factory=list)


class RunPrefilterScanRequest(BaseModel):
    """Input parameters for zero-cost static repository pre-filtering."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_path: str
    tenant_approved_providers: list[str] | None = None
