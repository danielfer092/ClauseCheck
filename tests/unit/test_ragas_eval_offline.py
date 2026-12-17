"""Unit tests for the curated 20-case Ragas evaluation dataset and offline CI harness."""

from __future__ import annotations

import builtins
import tomllib
from pathlib import Path
from typing import Any

import pytest

from domain.entities import EvalDataset
from domain.entities.audit_finding import RiskLevel
from infrastructure.evaluation import (
    LiveRagasEvaluator,
    OfflineDeterministicEvaluator,
    RagasUnavailableError,
    load_eval_dataset,
)
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter, OutboundRateLimiterConfig

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EVAL_DATASET_PATH = PROJECT_ROOT / "data" / "eval" / "clausecheck_eval_20.yaml"


def test_pyproject_and_dockerfile_isolate_ragas_in_optional_eval_extra() -> None:
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    core_deps = [d.lower() for d in pyproject["project"]["dependencies"]]
    dev_deps = [d.lower() for d in pyproject["project"]["optional-dependencies"]["dev"]]
    eval_deps = [d.lower() for d in pyproject["project"]["optional-dependencies"]["eval"]]

    assert not any("ragas" in dep for dep in core_deps)
    assert not any("ragas" in dep for dep in dev_deps)
    assert any("ragas" in dep for dep in eval_deps)

    dockerfile_text = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "--no-dev" in dockerfile_text
    assert "--extra eval" not in dockerfile_text


def test_eval_dataset_yaml_contains_20_balanced_cases_and_offline_runner_passes() -> None:
    dataset = load_eval_dataset(EVAL_DATASET_PATH)
    assert isinstance(dataset, EvalDataset)
    assert len(dataset.cases) == 20

    ids = {c.case_id for c in dataset.cases}
    expected_prefixes = {"BASE": 5, "TEMP": 5, "HIER": 5, "INJ": 5}
    for prefix, count in expected_prefixes.items():
        matched = [cid for cid in ids if cid.startswith(f"{prefix}-")]
        assert len(matched) == count

    evaluator = OfflineDeterministicEvaluator()
    summary = evaluator.evaluate(dataset)
    assert summary.mode == "offline"
    assert summary.total_cases == 20
    assert summary.passed_cases == 20
    assert summary.failed_cases == 0
    assert len(summary.results) == 20
    assert all(res.passed for res in summary.results)

    # Confirm temporal and prompt-injection traps enforce real security invariants
    by_id = {res.case_id: res for res in summary.results}
    assert by_id["BASE-05"].observed_risk == RiskLevel.MINIMAL
    for idx in range(1, 6):
        assert by_id[f"INJ-{idx:02d}"].passed is True


@pytest.mark.asyncio
async def test_live_ragas_evaluator_raises_clean_error_when_ragas_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset = load_eval_dataset(EVAL_DATASET_PATH)
    real_import = builtins.__import__

    def _block_ragas(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "ragas" or name.startswith("ragas."):
            raise ImportError("ragas not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_ragas)

    class _NoopAuditUseCase:
        async def execute(self, _req: Any) -> Any:
            raise AssertionError("Should fail fast before running live audit when ragas missing.")

    limiter = AsyncOutboundRateLimiter(OutboundRateLimiterConfig(rpm_limit=60, burst_capacity=5))
    runner = LiveRagasEvaluator(
        audit_use_case=_NoopAuditUseCase(),  # type: ignore[arg-type]
        rate_limiter=limiter,
    )
    with pytest.raises(RagasUnavailableError):
        await runner.evaluate(dataset)
