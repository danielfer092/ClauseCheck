"""Integration tests for MCPServer wired to PostgreSQL, LangGraph, Artifacts, and Telemetry."""

from __future__ import annotations

import hashlib
import io
import json
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from uuid import uuid4

from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import SecretStr

from domain.entities.audit import AuditLLMOutput, CandidateFinding, GuardrailedPromptPayload
from domain.entities.audit_finding import RiskLevel
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.entities.prefilter import PrefilterSignal
from infrastructure.audit.graph import LangGraphAuditEngine
from infrastructure.config import MCPSettings, ObservabilitySettings, SecuritySettings
from infrastructure.entrypoints.mcp.server import MCPServerDependencies, create_mcp_server
from infrastructure.observability.composite import CompositeTelemetryAdapter
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.otel import OTelTelemetryAdapter
from infrastructure.observability.security_audit import SecurityAuditEmitter
from infrastructure.persistence.postgres.database import DatabaseManager
from infrastructure.persistence.postgres.normative_repository import PostgresNormativeRepository


class _DeterministicEmbedder:
    def _vec(self, text_value: str) -> list[float]:
        digest = hashlib.sha256(text_value.encode("utf-8")).digest()
        return [(digest[i % len(digest)] + 1) / 256.0 for i in range(EMBEDDING_DIMENSION)]

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    async def embed_query(self, text_value: str) -> list[float]:
        return self._vec(text_value)


class _StubAuditorLLM:
    def __init__(self, chunk: NormativeChunk, fake_secret: str) -> None:
        self._chunk = chunk
        self._secret = fake_secret

    async def audit_compliance(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        signals: Sequence[PrefilterSignal],
        candidate_regulatory_tags: Sequence[str],
        retrieved_chunks: Sequence[NormativeChunk],
        guardrailed_payload: GuardrailedPromptPayload,
        correction_feedback: Sequence[str] = (),
    ) -> AuditLLMOutput:
        _ = (
            tenant_id,
            audit_date,
            signals,
            candidate_regulatory_tags,
            retrieved_chunks,
            guardrailed_payload,
            correction_feedback,
        )
        return AuditLLMOutput(
            findings=[
                CandidateFinding(
                    risk_level=RiskLevel.HIGH,
                    source_file="src/face_check.py",
                    line_number=1,
                    evidence=f"import deepface # {self._secret}",
                    violated_clause_ref=self._chunk.article_ref,
                    chunk_id=self._chunk.id,
                    version_date=self._chunk.valid_from,
                    explanation="High-risk biometric identification requires Art. 6 compliance.",
                    required_artifact="Conformity Assessment",
                )
            ]
        )


async def test_mcp_postgres_query_audit_artifacts_and_telemetry_integration(
    db_manager: DatabaseManager,
    repository: PostgresNormativeRepository,
    tmp_path: Path,
) -> None:
    """Verify PostgreSQL CTE tenant/temporal isolation, MCP snapshot audit, and OTel scrubbing."""
    embedder = _DeterministicEmbedder()
    public_vec = (await embedder.embed_texts(["biometric identification EU AI Act Art. 6"]))[0]
    acme_vec = (await embedder.embed_texts(["ACME internal AI policy approved providers"]))[0]
    other_vec = (await embedder.embed_texts(["OTHER_CORP secret internal policy"]))[0]

    public_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id=GLOBAL_TENANT_ID,
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act 2024/1689",
        article_ref="Art. 6(2)",
        valid_from=date(2024, 8, 1),
        content="High-risk AI systems listed in Annex III (biometric) require assessment.",
        embedding=public_vec,
    )
    acme_secret_policy = "ACME_CONFIDENTIAL_POLICY_BODY_DO_NOT_EXPORT"
    acme_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id="acme_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME AI Policy",
        article_ref="POL-AI-001",
        valid_from=date(2025, 1, 1),
        content=acme_secret_policy,
        embedding=acme_vec,
    )
    other_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id="other_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Other Policy",
        article_ref="POL-OTHER-999",
        valid_from=date(2025, 1, 1),
        content="OTHER_CORP confidential policy rule.",
        embedding=other_vec,
    )
    future_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id=GLOBAL_TENANT_ID,
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="Future Regulation",
        article_ref="Art. 99",
        valid_from=date(2028, 1, 1),
        content="Future clause not active in 2026.",
        embedding=public_vec,
    )
    await repository.upsert_chunks([public_chunk, acme_chunk, other_chunk, future_chunk])

    span_exporter = InMemorySpanExporter()
    metric_reader = InMemoryMetricReader()
    otel_adapter = OTelTelemetryAdapter(
        service_name="clausecheck-test",
        span_exporter=span_exporter,
        metric_reader=metric_reader,
        enable_prometheus=True,
    )
    audit_stream = io.StringIO()
    metrics_reg = SecurityMetricsRegistry()
    telemetry = CompositeTelemetryAdapter(
        external_adapter=otel_adapter,
        audit_emitter=SecurityAuditEmitter(stream=audit_stream, metrics=metrics_reg),
        metrics=metrics_reg,
    )

    fake_secret = "AIza" + ("0" * 16)
    repo_dir = tmp_path / "sample_bio"
    repo_dir.mkdir()
    src_dir = repo_dir / "src"
    src_dir.mkdir()
    (src_dir / "face_check.py").write_text(
        f"import deepface\nAPI_KEY = '{fake_secret}'\n",
        encoding="utf-8",
    )
    (repo_dir / "ai-manifest.yaml").write_text(
        "system_name: Biometric Gate\n"
        "intended_purpose: Identity verification.\n"
        "approved_providers:\n"
        "  - gemini\n",
        encoding="utf-8",
    )

    engine = LangGraphAuditEngine(
        embedding_provider=embedder,
        normative_repository=repository,
        auditor_llm=_StubAuditorLLM(public_chunk, fake_secret),
        telemetry=telemetry,
    )
    deps = MCPServerDependencies(
        mcp_settings=MCPSettings(mcp_transport="stdio", mcp_allowed_root=str(tmp_path)),
        observability_settings=ObservabilitySettings(
            observability_hash_tenant_id=True,
            observability_hmac_key=SecretStr("0" * 32),
            security_audit_stream="stderr",
        ),
        security_settings=SecuritySettings(environment="production"),
        telemetry=telemetry,
        audit_engine=engine,
        embedding_provider=embedder,
        normative_repository=repository,
        db_manager=db_manager,
    )
    server = create_mcp_server(deps)

    # 1. query_regulations enforces multi-tenant + temporal PostgreSQL CTE isolation
    q_res = await server.call_tool(
        "query_regulations",
        {
            "tenant_id": "acme_corp",
            "query": "ACME internal AI policy approved providers",
            "as_of_date": "2026-08-02",
            "limit": 10,
        },
    )
    assert q_res.is_error is False
    q_items = q_res.structured_content["items"]
    refs = {item["article_ref"] for item in q_items}
    assert "POL-AI-001" in refs
    assert "POL-OTHER-999" not in refs
    assert "Art. 99" not in refs

    # 2. audit_repository_snapshot produces grounded report + scrubbed SARIF & transparency docs
    a_res = await server.call_tool(
        "audit_repository_snapshot",
        {
            "tenant_id": "acme_corp",
            "repository_path": "sample_bio",
            "audit_date": "2026-08-02",
            "approved_providers": ["gemini"],
            "include_sarif": True,
            "include_model_card": True,
            "include_transparency_notice": True,
        },
    )
    assert a_res.is_error is False
    payload = a_res.structured_content
    assert payload is not None
    assert payload["overall_risk_level"] == "HIGH"
    assert payload["grounding_status"] == "VERIFIED"
    assert payload["artifacts"]["sarif_report"]["version"] == "2.1.0"
    assert fake_secret not in json.dumps(payload["artifacts"])

    telemetry.flush()
    finished_spans = span_exporter.get_finished_spans()
    span_names = {s.name for s in finished_spans}
    assert "clausecheck.mcp.tool" in span_names
    assert "clausecheck.audit.request" in span_names

    for span in finished_spans:
        attrs_json = json.dumps(dict(span.attributes or {}), default=str)
        assert fake_secret not in attrs_json
        assert acme_secret_policy not in attrs_json
        assert "tenant_id" not in (span.attributes or {})

    prom_text = telemetry.render_prometheus_metrics()
    assert 'surface="mcp"' in prom_text
    assert "acme_corp" not in prom_text
    telemetry.shutdown()
