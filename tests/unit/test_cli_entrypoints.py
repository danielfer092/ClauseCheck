"""Unit tests for ingestion and pre-filter CLI entrypoints."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from uuid import UUID

import pytest

from domain.entities.audit import AuditLLMOutput, AuditReport
from domain.entities.normative_chunk import EMBEDDING_DIMENSION, NormativeChunk
from domain.entities.prefilter import PrefilterSignal
from domain.ports.compliance_auditor_llm import ComplianceAuditorLLM
from infrastructure.entrypoints.cli.audit import run_audit_cli
from infrastructure.entrypoints.cli.ingest import run_ingest_cli
from infrastructure.entrypoints.cli.prefilter import main as prefilter_main


class _FakeEmbeddingProvider:
    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [[0.1] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        return [0.1] * EMBEDDING_DIMENSION


class _RecordingRepository:
    def __init__(self) -> None:
        self.chunks: list[NormativeChunk] = []

    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]:
        self.chunks.extend(chunks)
        return [chunk.id for chunk in chunks]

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
        return []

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


def test_prefilter_cli_outputs_json_and_handles_invalid_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Emit PrefilterAssessment JSON on stdout and exit 1 on missing repo."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import openai\n", encoding="utf-8")
    (repo / "ai-manifest.yaml").write_text(
        "intended_purpose: Internal developer documentation search assistant.\n",
        encoding="utf-8",
    )

    exit_code = prefilter_main(["--repo", str(repo), "--approved-provider", "gemini"])
    assert exit_code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["requires_llm_audit"] is True
    assert any(sig["category"] == "SHADOW_AI" for sig in payload["signals"])

    bad_code = prefilter_main(["--repo", str(tmp_path / "missing")])
    assert bad_code == 1
    bad_captured = capsys.readouterr()
    assert bad_captured.err.strip()


async def test_ingest_cli_outputs_json_and_enforces_tenant_rules(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Ingest YAML document with injected dependencies and exit 1 on tenant violation."""
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        """
norm_name: "ACME Policy"
source_type: "internal_policy"
hierarchy_level: 4
default_valid_from: "2026-01-01"
clauses:
  - article_ref: "Clause 1"
    section_path: "Section 1"
    content: "Use approved AI models only."
""".strip(),
        encoding="utf-8",
    )

    repo = _RecordingRepository()
    code = await run_ingest_cli(
        ["--source", str(policy), "--tenant-id", "acme_corp"],
        embedding_provider=_FakeEmbeddingProvider(),
        repository=repo,
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["documents_processed"] == 1
    assert out["chunks_persisted"] == 1
    assert len(repo.chunks) == 1
    assert repo.chunks[0].tenant_id == "acme_corp"

    bad_code = await run_ingest_cli(
        ["--source", str(policy), "--tenant-id", "global"],
        embedding_provider=_FakeEmbeddingProvider(),
        repository=_RecordingRepository(),
    )
    assert bad_code == 1
    assert capsys.readouterr().err.strip()


async def test_audit_cli_outputs_audit_report_json_and_handles_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Run local audit CLI end-to-end with injected dependencies and exit 1 on errors."""
    clean_repo = tmp_path / "clean-repo"
    clean_repo.mkdir()
    (clean_repo / "utils.py").write_text("import json\n", encoding="utf-8")

    class _UnusedLLM:
        async def audit_compliance(
            self,
            *,
            tenant_id: str,
            audit_date: date,
            signals: Sequence[PrefilterSignal],
            candidate_regulatory_tags: Sequence[str],
            retrieved_chunks: Sequence[NormativeChunk],
            guardrailed_payload: object,
            correction_feedback: Sequence[str] = (),
        ) -> AuditLLMOutput:
            raise AssertionError("LLM should not run on clean repo short-circuit.")

    llm: ComplianceAuditorLLM = _UnusedLLM()  # type: ignore[assignment]
    code = await run_audit_cli(
        [
            "--tenant-id",
            "acme_corp",
            "--repo",
            str(clean_repo),
            "--audit-date",
            "2026-08-02",
            "--approved-provider",
            "gemini",
        ],
        embedding_provider=_FakeEmbeddingProvider(),
        repository=_RecordingRepository(),
        auditor_llm=llm,
    )
    assert code == 0
    report = AuditReport.model_validate_json(capsys.readouterr().out)
    assert report.tenant_id == "acme_corp"
    assert report.short_circuited is True

    bad_date_code = await run_audit_cli(
        ["--tenant-id", "acme_corp", "--repo", str(clean_repo), "--audit-date", "not-a-date"],
        embedding_provider=_FakeEmbeddingProvider(),
        repository=_RecordingRepository(),
        auditor_llm=llm,
    )
    assert bad_date_code == 1
    assert capsys.readouterr().err.strip()

    bad_tenant_code = await run_audit_cli(
        ["--tenant-id", "../bad", "--repo", str(clean_repo)],
        embedding_provider=_FakeEmbeddingProvider(),
        repository=_RecordingRepository(),
        auditor_llm=llm,
    )
    assert bad_tenant_code == 1
    assert capsys.readouterr().err.strip()
