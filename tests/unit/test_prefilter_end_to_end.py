"""End-to-end pre-filter tests exercising AC-09 across LocalRepositoryScanner and use case."""

from __future__ import annotations

from pathlib import Path

from application.dtos.ingestion import RunPrefilterScanRequest
from application.use_cases.run_prefilter_scan import RunPrefilterScanUseCase
from domain.entities.prefilter import SignalCategory
from infrastructure.scanners.python_repository_scanner import LocalRepositoryScanner


async def test_ac09_four_synthetic_repositories_end_to_end(tmp_path: Path) -> None:
    """Verify AC-09 triage across clean, missing-context biometric, Shadow AI, and __import__."""
    use_case = RunPrefilterScanUseCase(scanner=LocalRepositoryScanner())

    # 1. Clean utility repo
    clean_repo = tmp_path / "clean_repo"
    clean_repo.mkdir()
    (clean_repo / "calc.py").write_text("import json\nimport math\n", encoding="utf-8")
    (clean_repo / "README.md").write_text("Standard math helpers.", encoding="utf-8")
    clean_res = await use_case.execute(RunPrefilterScanRequest(repository_path=str(clean_repo)))
    assert clean_res.requires_llm_audit is False
    assert clean_res.needs_human_review is False
    assert clean_res.signals == []

    # 2. Biometric repo with missing intent context
    bio_repo = tmp_path / "bio_repo"
    bio_repo.mkdir()
    (bio_repo / "auth.py").write_text("import face_recognition\n", encoding="utf-8")
    (bio_repo / "README.md").write_text("", encoding="utf-8")
    bio_res = await use_case.execute(RunPrefilterScanRequest(repository_path=str(bio_repo)))
    assert bio_res.requires_llm_audit is True
    assert bio_res.needs_human_review is True
    assert any(s.category == SignalCategory.BIOMETRICS for s in bio_res.signals)

    # 3. Repo declaring approved gemini but also importing openai (Shadow AI)
    shadow_repo = tmp_path / "shadow_repo"
    shadow_repo.mkdir()
    (shadow_repo / "ai-manifest.yaml").write_text(
        "system_name: FAQ Bot\n"
        "intended_purpose: Customer support FAQ bot answering public docs.\n"
        "approved_providers:\n"
        "  - gemini\n",
        encoding="utf-8",
    )
    (shadow_repo / "llm.py").write_text(
        "import google.genai\nimport openai\n",
        encoding="utf-8",
    )
    shadow_res = await use_case.execute(RunPrefilterScanRequest(repository_path=str(shadow_repo)))
    assert shadow_res.requires_llm_audit is True
    assert shadow_res.needs_human_review is False
    shadow_signals = [s for s in shadow_res.signals if s.category == SignalCategory.SHADOW_AI]
    assert len(shadow_signals) == 1
    assert shadow_signals[0].provider_name == "openai"

    # 4. Repo using dynamic __import__('openai')
    dyn_repo = tmp_path / "dyn_repo"
    dyn_repo.mkdir()
    (dyn_repo / "ai-manifest.yaml").write_text(
        "intended_purpose: Internal document summarization tool with human oversight.\n",
        encoding="utf-8",
    )
    (dyn_repo / "loader.py").write_text("mod = __import__('openai')\n", encoding="utf-8")
    dyn_res = await use_case.execute(RunPrefilterScanRequest(repository_path=str(dyn_repo)))
    assert dyn_res.requires_llm_audit is True
    assert dyn_res.needs_human_review is True
    assert any(s.category == SignalCategory.DYNAMIC_IMPORT for s in dyn_res.signals)
