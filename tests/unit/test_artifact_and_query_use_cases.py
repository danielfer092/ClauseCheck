"""Unit tests for Sprint 5 application DTOs and use cases."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, date, datetime
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from application.dtos.artifacts import (
    GenerateComplianceArtifactsRequest,
    QueryNormativeCorpusRequest,
)
from application.use_cases.generate_compliance_artifacts import (
    GenerateComplianceArtifactsUseCase,
)
from application.use_cases.query_normative_corpus import QueryNormativeCorpusUseCase
from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import (
    ArtifactExportError,
    InvalidQueryError,
    TemporalValidityError,
    TenantIsolationViolationError,
)


class _StubScrubber:
    def scrub(self, text: str) -> str:
        return text.replace("AIza" + ("0" * 16), "[REDACTED]")


class _FakeEmbedder:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        return [[0.1] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        return [0.1] * EMBEDDING_DIMENSION


class _FakeNormativeRepo:
    def __init__(self, chunks: list[NormativeChunk]) -> None:
        self._chunks = chunks
        self.last_args: tuple[str, str, date, int] | None = None

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        return [c.id for c in chunks]

    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None:
        return None

    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]:
        self.last_args = (tenant_id, query_text, as_of_date, limit)
        return self._chunks[:limit]

    async def find_by_article_refs(
        self,
        tenant_id: str,
        norm_name: str,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        return []

    async def find_public_law_by_article_refs(
        self,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        return []


def _make_report() -> AuditReport:
    secret = "AIza" + ("0" * 16)
    finding = AuditFinding(
        risk_level=RiskLevel.HIGH,
        source_file="src/app.py",
        line_number=4,
        evidence=f"Biometric call with {secret}",
        violated_clause_ref="EU AI Act Art. 6(2)",
        chunk_id=uuid4(),
        version_date=date(2026, 8, 2),
        explanation="High-risk classification triggered.",
        required_artifact="Conformity Assessment",
        needs_human_review=False,
        citation_verified=True,
    )
    return AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="demo-ai",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.VERIFIED,
        findings=[finding],
        needs_human_review=False,
        prefilter_assessment=PrefilterAssessment(
            repository_root_name="demo-ai",
            scanned_python_files=1,
            requires_llm_audit=True,
            needs_human_review=False,
        ),
    )


def test_generate_compliance_artifacts_use_case_stateless_and_selective() -> None:
    """Use case validates non-empty format selection and returns only requested artifacts."""
    report = _make_report()
    with pytest.raises(ArtifactExportError):
        GenerateComplianceArtifactsRequest(
            audit_report=report,
            include_sarif=False,
            include_model_card=False,
            include_transparency_notice=False,
            include_pr_summary=False,
        )

    req = GenerateComplianceArtifactsRequest(
        audit_report=report,
        include_sarif=True,
        include_model_card=True,
        include_transparency_notice=False,
        include_pr_summary=True,
        tool_version="0.5.0",
    )
    bundle = GenerateComplianceArtifactsUseCase(text_scrubber=_StubScrubber()).execute(req)
    assert bundle.sarif_report is not None
    assert bundle.sarif_report["runs"][0]["tool"]["driver"]["version"] == "0.5.0"
    assert bundle.model_card_markdown is not None
    assert bundle.transparency_notice_markdown is None
    assert bundle.pr_summary_markdown is not None
    assert "AIza" + ("0" * 16) not in bundle.model_card_markdown


async def test_query_normative_corpus_use_case_validation_and_scope_guards() -> None:
    """Validates tenant/query bounds, defaults date to UTC today, and enforces scope checks."""
    with pytest.raises(TenantIsolationViolationError):
        QueryNormativeCorpusRequest(tenant_id="bad tenant!", query="AI Act")
    with pytest.raises(InvalidQueryError):
        QueryNormativeCorpusRequest(tenant_id="acme_corp", query="   ")
    with pytest.raises(ValidationError):
        QueryNormativeCorpusRequest(tenant_id="acme_corp", query="AI Act", limit=25)

    secret = "AIza" + ("0" * 16)
    public_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id=GLOBAL_TENANT_ID,
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 50(1)",
        valid_from=date(2024, 8, 1),
        content=f"Transparency rule {secret} " + ("x" * 1100),
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    embedder = _FakeEmbedder()
    repo = _FakeNormativeRepo([public_chunk])
    uc = QueryNormativeCorpusUseCase(
        embedding_provider=embedder,
        normative_repository=repo,
        text_scrubber=_StubScrubber(),
    )

    resp = await uc.execute(QueryNormativeCorpusRequest(tenant_id="acme_corp", query="Art. 50"))
    assert resp.as_of_date == datetime.now(UTC).date()
    assert resp.total_returned == 1
    assert embedder.calls == [["Art. 50"]]
    assert repo.last_args == ("acme_corp", "Art. 50", resp.as_of_date, 5)
    assert secret not in resp.items[0].excerpt
    assert len(resp.items[0].excerpt) <= 1000

    # Defense-in-depth rejects cross-tenant or inactive chunks leaked by a buggy repo
    leaked_tenant = NormativeChunk(
        id=uuid4(),
        tenant_id="other_tenant",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Other Policy",
        article_ref="POL-9",
        valid_from=date(2024, 1, 1),
        content="Confidential other tenant rule.",
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    bad_repo = _FakeNormativeRepo([leaked_tenant])
    bad_uc = QueryNormativeCorpusUseCase(
        embedding_provider=embedder,
        normative_repository=bad_repo,
    )
    with pytest.raises(TenantIsolationViolationError):
        await bad_uc.execute(
            QueryNormativeCorpusRequest(
                tenant_id="acme_corp",
                query="POL-9",
                as_of_date=date(2026, 8, 2),
            )
        )

    expired_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id=GLOBAL_TENANT_ID,
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 5",
        valid_from=date(2027, 1, 1),
        content="Future rule.",
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    future_uc = QueryNormativeCorpusUseCase(
        embedding_provider=embedder,
        normative_repository=_FakeNormativeRepo([expired_chunk]),
    )
    with pytest.raises(TemporalValidityError):
        await future_uc.execute(
            QueryNormativeCorpusRequest(
                tenant_id="acme_corp",
                query="Art. 5",
                as_of_date=date(2026, 8, 2),
            )
        )
