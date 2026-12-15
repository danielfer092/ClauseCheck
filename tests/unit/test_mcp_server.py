"""Unit tests for MCPServer (mcp==2.3.0), 4 snapshot tools, dual transport, and telemetry."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import SecretStr

from domain.entities.audit import (
    AuditReport,
    GroundingStatus,
    PrefilterAssessment,
)
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import (
    EMBEDDING_DIMENSION,
    GLOBAL_TENANT_ID,
    HierarchyLevel,
    NormativeChunk,
    SourceType,
)
from domain.exceptions import MCPBoundaryError
from domain.ports.telemetry import (
    AttributePrimitive,
    PipelineStage,
    SecurityAuditEvent,
    SecurityEventType,
    TelemetrySpanHandle,
    TelemetrySurface,
)
from infrastructure.config import (
    AuditEngineSettings,
    MCPSettings,
    ObservabilitySettings,
    SecuritySettings,
)
from infrastructure.entrypoints.mcp.server import (
    MCPServerDependencies,
    create_mcp_server,
    create_streamable_http_app,
)


class _RecordingSpan:
    def __init__(self, name: str, attrs: dict[str, AttributePrimitive]) -> None:
        self.name = name
        self.attrs = dict(attrs)
        self.exceptions: list[BaseException] = []

    def set_attribute(self, key: str, value: AttributePrimitive) -> None:
        self.attrs[key] = value

    def record_exception(self, exc: BaseException) -> None:
        self.exceptions.append(exc)


class _RecordingTelemetry:
    def __init__(self) -> None:
        self.spans: list[_RecordingSpan] = []
        self.audit_requests: list[tuple[TelemetrySurface, float, bool, str]] = []
        self.security_events: list[tuple[SecurityEventType, int]] = []
        self.security_audits: list[SecurityAuditEvent] = []
        self.exceptions: list[BaseException] = []
        self.flushed = 0
        self.shutdown_calls = 0

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, AttributePrimitive] | None = None,
    ) -> Iterator[TelemetrySpanHandle]:
        span = _RecordingSpan(name, dict(attributes or {}))
        self.spans.append(span)
        yield span

    def record_audit_request(
        self,
        *,
        surface: TelemetrySurface,
        duration_seconds: float,
        short_circuited: bool,
        grounding_status: str,
    ) -> None:
        self.audit_requests.append((surface, duration_seconds, short_circuited, grounding_status))

    def record_stage_duration(self, *, stage: PipelineStage, duration_seconds: float) -> None:
        _ = (stage, duration_seconds)

    def record_http_error(self, *, status_code: int, error_code: str) -> None:
        _ = (status_code, error_code)

    def record_security_event(self, *, event_type: SecurityEventType, amount: int = 1) -> None:
        self.security_events.append((event_type, amount))

    def emit_security_audit(self, event: SecurityAuditEvent) -> None:
        self.security_audits.append(event)

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        _ = (provider, model, input_tokens, output_tokens)

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        _ = context
        self.exceptions.append(exc)

    def get_llm_callbacks(self) -> Sequence[object]:
        return ()

    def flush(self) -> None:
        self.flushed += 1

    def shutdown(self) -> None:
        self.shutdown_calls += 1


class _FakeAuditEngine:
    def __init__(self, telemetry: _RecordingTelemetry) -> None:
        self.calls: list[tuple[str, TelemetrySurface, bool]] = []
        self._telemetry = telemetry

    async def run_audit(
        self,
        *,
        tenant_id: str,
        assessment: PrefilterAssessment,
        audit_date: date,
        force_llm_audit: bool = False,
        code_excerpts: Mapping[str, str] | None = None,
        surface: TelemetrySurface = "api",
    ) -> AuditReport:
        _ = code_excerpts
        self.calls.append((tenant_id, surface, force_llm_audit))
        if not assessment.requires_llm_audit and not force_llm_audit:
            self._telemetry.record_audit_request(
                surface=surface,
                duration_seconds=0.01,
                short_circuited=True,
                grounding_status=GroundingStatus.SHORT_CIRCUITED.value,
            )
            return AuditReport(
                tenant_id=tenant_id,
                audit_date=audit_date,
                repository_name=assessment.repository_root_name,
                short_circuited=True,
                overall_risk_level=RiskLevel.MINIMAL,
                grounding_status=GroundingStatus.SHORT_CIRCUITED,
                findings=[],
                needs_human_review=assessment.needs_human_review,
                escalation_reasons=list(assessment.escalation_reasons),
                prefilter_assessment=assessment,
            )

        finding = AuditFinding(
            risk_level=RiskLevel.HIGH,
            source_file="src/bio.py",
            line_number=5,
            evidence="Biometric detector",
            violated_clause_ref="EU AI Act Art. 6(2)",
            chunk_id=uuid4(),
            version_date=date(2026, 8, 2),
            explanation="High-risk biometric usage.",
            required_artifact="Conformity Assessment",
            needs_human_review=True,
            citation_verified=True,
        )
        self._telemetry.record_audit_request(
            surface=surface,
            duration_seconds=0.05,
            short_circuited=False,
            grounding_status=GroundingStatus.VERIFIED.value,
        )
        return AuditReport(
            tenant_id=tenant_id,
            audit_date=audit_date,
            repository_name=assessment.repository_root_name,
            short_circuited=False,
            overall_risk_level=RiskLevel.HIGH,
            grounding_status=GroundingStatus.VERIFIED,
            findings=[finding],
            needs_human_review=True,
            escalation_reasons=["High-risk AI system detected."],
            prefilter_assessment=assessment,
        )


class _FakeEmbedder:
    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [[0.1] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        return [0.1] * EMBEDDING_DIMENSION


class _FakeNormativeRepo:
    def __init__(self, chunks: list[NormativeChunk]) -> None:
        self._chunks = chunks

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
        _ = (query_text, query_embedding)
        visible = [
            c
            for c in self._chunks
            if (c.source_type == SourceType.PUBLIC_LAW or c.tenant_id == tenant_id)
            and c.is_active_on(as_of_date)
        ]
        return visible[:limit]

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


class _StubTokenVerifier:
    async def verify_token(self, token: str) -> None:
        return None


def _build_deps(
    tmp_path: Path,
    *,
    transport: str = "stdio",
    allow_writes: bool = False,
) -> tuple[MCPServerDependencies, _RecordingTelemetry, _FakeAuditEngine]:
    telemetry = _RecordingTelemetry()
    engine = _FakeAuditEngine(telemetry)
    public_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id=GLOBAL_TENANT_ID,
        source_type=SourceType.PUBLIC_LAW,
        hierarchy_level=HierarchyLevel.EU_REGULATION,
        norm_name="EU AI Act",
        article_ref="Art. 50(1)",
        valid_from=date(2024, 8, 1),
        content="Transparency obligations apply to interactive AI.",
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    tenant_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id="acme_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME Internal Policy",
        article_ref="POL-AI-001",
        valid_from=date(2025, 1, 1),
        content="CONFIDENTIAL internal policy clause.",
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    other_chunk = NormativeChunk(
        id=uuid4(),
        tenant_id="other_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="Other Policy",
        article_ref="POL-OTHER-9",
        valid_from=date(2025, 1, 1),
        content="Secret other tenant clause.",
        embedding=[0.1] * EMBEDDING_DIMENSION,
    )
    deps = MCPServerDependencies(
        mcp_settings=MCPSettings(
            mcp_transport=transport,  # type: ignore[arg-type]
            mcp_allowed_root=str(tmp_path),
            mcp_allow_local_artifact_writes=allow_writes,
        ),
        observability_settings=ObservabilitySettings(
            observability_hash_tenant_id=True,
            observability_hmac_key=SecretStr("0" * 32),
            security_audit_stream="stdout",  # must be forced to stderr in stdio mode
        ),
        security_settings=SecuritySettings(environment="production"),
        telemetry=telemetry,
        audit_engine=engine,
        embedding_provider=_FakeEmbedder(),
        normative_repository=_FakeNormativeRepo([public_chunk, tenant_chunk, other_chunk]),
    )
    return deps, telemetry, engine


async def test_mcp_server_registers_four_tools_and_audits_snapshot_with_artifacts(
    tmp_path: Path,
) -> None:
    """MCPServer registers 4 tools, runs €0 short-circuit & bundled artifact generation."""
    repo = tmp_path / "clean_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", "utf-8")
    (repo / "README.md").write_text("Pure utility math helpers.\n", "utf-8")

    deps, telemetry, engine = _build_deps(tmp_path)
    server = create_mcp_server(deps)
    assert isinstance(server, MCPServer)

    tools = await server.list_tools()
    assert {t.name for t in tools} == {
        "audit_repository_snapshot",
        "prefilter_repository_snapshot",
        "query_regulations",
        "generate_compliance_artifacts",
    }

    res = await server.call_tool(
        "audit_repository_snapshot",
        {
            "tenant_id": "acme_corp",
            "repository_path": "clean_repo",
            "audit_date": "2026-08-02",
            "include_sarif": True,
            "include_model_card": True,
            "include_transparency_notice": True,
        },
    )
    assert res.is_error is False
    payload = res.structured_content
    assert payload is not None
    assert payload["short_circuited"] is True
    assert payload["overall_risk_level"] == "MINIMAL"
    assert payload["artifacts"]["sarif_report"]["version"] == "2.1.0"
    assert "Model & System Card" in payload["artifacts"]["model_card_markdown"]
    assert "Article 50" in payload["artifacts"]["transparency_notice_markdown"]
    assert engine.calls == [("acme_corp", "mcp", False)]
    assert telemetry.audit_requests[0][0] == "mcp"
    assert telemetry.spans[0].attrs["mcp.tool_name"] == "audit_repository_snapshot"
    assert telemetry.spans[0].attrs["mcp.transport"] == "stdio"
    assert "repository_path" not in telemetry.spans[0].attrs


async def test_mcp_prefilter_and_query_regulations_and_stateless_artifacts(
    tmp_path: Path,
) -> None:
    """Prefilter uses zero DB/LLM; query_regulations isolates tenants; artifacts stay stateless."""
    repo = tmp_path / "ai_repo"
    repo.mkdir()
    (repo / "app.py").write_text("import openai\n", "utf-8")

    deps, telemetry, engine = _build_deps(tmp_path)
    server = create_mcp_server(deps)

    prefilter_res = await server.call_tool(
        "prefilter_repository_snapshot",
        {"repository_path": "ai_repo", "approved_providers": ["gemini"]},
    )
    assert prefilter_res.is_error is False
    assert prefilter_res.structured_content is not None
    assert prefilter_res.structured_content["requires_llm_audit"] is True
    assert engine.calls == []

    query_res = await server.call_tool(
        "query_regulations",
        {"tenant_id": "acme_corp", "query": "Art. 50 policy", "as_of_date": "2026-08-02"},
    )
    assert query_res.is_error is False
    q_data = query_res.structured_content
    assert q_data is not None
    returned_refs = {item["article_ref"] for item in q_data["items"]}
    assert "Art. 50(1)" in returned_refs
    assert "POL-AI-001" in returned_refs
    assert "POL-OTHER-9" not in returned_refs
    # Raw query text and internal_policy content must never leak into telemetry spans
    query_span = telemetry.spans[-1]
    assert "Art. 50 policy" not in json.dumps(query_span.attrs)

    # Stateless artifact generation from inline_payload audit report
    audit_res = await server.call_tool(
        "audit_repository_snapshot",
        {
            "tenant_id": "acme_corp",
            "inline_payload": {
                "repository_name": "inline-ai",
                "files": [{"path": "src/bio.py", "content": "import deepface\n"}],
            },
            "audit_date": "2026-08-02",
        },
    )
    report_dict = audit_res.structured_content["audit_report"]
    art_res = await server.call_tool(
        "generate_compliance_artifacts",
        {
            "audit_report": report_dict,
            "include_sarif": True,
            "include_pr_summary": True,
        },
    )
    assert art_res.is_error is False
    art_data = art_res.structured_content
    assert art_data is not None
    assert art_data["sarif_report"]["version"] == "2.1.0"
    assert art_data["pr_summary_markdown"].startswith("<!-- clausecheck-compliance-summary -->")


async def test_mcp_security_boundaries_local_confinement_and_remote_prohibition(
    tmp_path: Path,
) -> None:
    """Blocks traversal locally, forbids disk access remotely, and scrubs error messages."""
    outside = tmp_path.parent / f"outside_{uuid4().hex[:8]}"
    outside.mkdir(exist_ok=True)
    try:
        deps_local, telemetry_local, _ = _build_deps(tmp_path, transport="stdio")
        server_local = create_mcp_server(deps_local)

        with pytest.raises(ToolError):
            await server_local.call_tool(
                "audit_repository_snapshot",
                {"tenant_id": "acme_corp", "repository_path": str(outside)},
            )
        assert any(
            e.event_type == "security.mcp.path_denied" for e in telemetry_local.security_audits
        )

        with pytest.raises(ToolError) as bad_tenant_exc:
            await server_local.call_tool(
                "query_regulations",
                {"tenant_id": "invalid tenant!", "query": "AI Act"},
            )
        assert ("allowlist_422", 1) in telemetry_local.security_events
        assert "invalid tenant!" in str(bad_tenant_exc.value) or "tenant_id" in str(
            bad_tenant_exc.value
        )

        # Remote streamable_http forbids repository_path and output_dir unconditionally
        deps_remote, telemetry_remote, _ = _build_deps(
            tmp_path, transport="streamable_http", allow_writes=True
        )
        server_remote = create_mcp_server(deps_remote)

        with pytest.raises(ToolError):
            await server_remote.call_tool(
                "audit_repository_snapshot",
                {"tenant_id": "acme_corp", "repository_path": "clean_repo"},
            )
        assert any(
            e.event_type == "security.mcp.remote_path_forbidden"
            for e in telemetry_remote.security_audits
        )

        # Remote still accepts inline_payload
        inline_ok = await server_remote.call_tool(
            "prefilter_repository_snapshot",
            {
                "inline_payload": {
                    "repository_name": "remote-repo",
                    "files": [{"path": "app.py", "content": "print('ok')\n"}],
                }
            },
        )
        assert inline_ok.is_error is False

        # Production streamable_http app fails closed without TokenVerifier
        with pytest.raises(MCPBoundaryError):
            create_streamable_http_app(deps_remote, token_verifier=None)

        app = create_streamable_http_app(
            deps_remote,
            token_verifier=_StubTokenVerifier(),  # type: ignore[arg-type]
        )
        assert app is not None
    finally:
        outside.rmdir()


async def test_mcp_stdio_ast_dos_and_opt_in_local_artifact_writes(tmp_path: Path) -> None:
    """Emits ast_dos event on syntax-error code and confines optional local artifact writes."""
    repo = tmp_path / "broken_repo"
    repo.mkdir()
    (repo / "broken.py").write_text("def broken(:\n", encoding="utf-8")

    deps, telemetry, _ = _build_deps(tmp_path, transport="stdio", allow_writes=True)
    server = create_mcp_server(deps)

    res = await server.call_tool(
        "audit_repository_snapshot",
        {"tenant_id": "acme_corp", "repository_path": "broken_repo"},
    )
    assert res.is_error is False
    assert any(ev[0] == "ast_dos" for ev in telemetry.security_events)

    report_dict = res.structured_content["audit_report"]
    # Allowed confined output_dir write
    write_res = await server.call_tool(
        "generate_compliance_artifacts",
        {
            "audit_report": report_dict,
            "include_sarif": True,
            "output_dir": "out_artifacts",
        },
    )
    assert write_res.is_error is False
    assert (tmp_path / "out_artifacts" / "clausecheck-results.sarif").exists()

    # Traversal output_dir rejected fail-closed
    with pytest.raises(ToolError):
        await server.call_tool(
            "generate_compliance_artifacts",
            {
                "audit_report": report_dict,
                "include_sarif": True,
                "output_dir": "../outside_dir",
            },
        )
    assert any(e.event_type == "security.mcp.path_denied" for e in telemetry.security_audits)


async def test_mcp_enforces_inline_bounds_max_query_chars_and_default_tenant_fallback(
    tmp_path: Path,
) -> None:
    """Enforces AuditEngineSettings inline bounds, mcp_max_query_chars, and default tenant."""
    deps, telemetry, _ = _build_deps(tmp_path)
    tight_deps = MCPServerDependencies(
        mcp_settings=MCPSettings(
            mcp_transport="stdio",
            mcp_allowed_root=str(tmp_path),
            mcp_default_tenant_id="acme_corp",
            mcp_max_query_chars=30,
        ),
        observability_settings=deps.observability_settings,
        security_settings=deps.security_settings,
        audit_engine_settings=AuditEngineSettings(
            audit_max_inline_files=2,
            audit_max_inline_file_bytes=1024,
            audit_max_inline_total_bytes=1500,
        ),
        telemetry=telemetry,
        audit_engine=deps.audit_engine,
        embedding_provider=deps.embedding_provider,
        normative_repository=deps.normative_repository,
    )
    server = create_mcp_server(tight_deps)

    # 1. Exceeding audit_max_inline_files fails closed in prefilter & audit
    too_many_files = {
        "repository_name": "many",
        "files": [{"path": f"f{i}.py", "content": "x = 1\n"} for i in range(3)],
    }
    for tool_name, args in (
        ("prefilter_repository_snapshot", {"inline_payload": too_many_files}),
        ("audit_repository_snapshot", {"inline_payload": too_many_files}),
    ):
        with pytest.raises(ToolError, match="maximum file count"):
            await server.call_tool(tool_name, args)

    # 2. Exceeding audit_max_inline_total_bytes fails closed
    too_many_bytes = {
        "repository_name": "heavy",
        "files": [
            {"path": "a.py", "content": "x" * 900},
            {"path": "b.py", "content": "y" * 900},
        ],
    }
    with pytest.raises(ToolError, match="total byte limit"):
        await server.call_tool(
            "audit_repository_snapshot",
            {"inline_payload": too_many_bytes},
        )
    assert ("allowlist_422", 1) in telemetry.security_events

    # 3. mcp_max_query_chars enforces configured query limit in query_regulations
    with pytest.raises(ToolError, match="maximum length of 30"):
        await server.call_tool("query_regulations", {"query": "x" * 31})

    # 4. Omitting tenant_id uses validated mcp_default_tenant_id fallback
    ok_query = await server.call_tool("query_regulations", {"query": "Art. 50"})
    assert ok_query.is_error is False
    assert ok_query.structured_content is not None
    assert ok_query.structured_content["tenant_id"] == "acme_corp"

    ok_audit = await server.call_tool(
        "audit_repository_snapshot",
        {
            "inline_payload": {
                "repository_name": "clean-inline",
                "files": [{"path": "app.py", "content": "def f() -> int:\n    return 1\n"}],
            }
        },
    )
    assert ok_audit.is_error is False
    assert ok_audit.structured_content is not None
    assert ok_audit.structured_content["tenant_id"] == "acme_corp"

    # 5. Unconfigured default tenant still fails closed when tenant_id omitted or blank
    no_default_deps, _, _ = _build_deps(tmp_path)
    no_default_server = create_mcp_server(no_default_deps)
    with pytest.raises(ToolError):
        await no_default_server.call_tool("query_regulations", {"query": "Art. 50"})
    with pytest.raises(ToolError):
        await server.call_tool("query_regulations", {"tenant_id": "  ", "query": "Art. 50"})
