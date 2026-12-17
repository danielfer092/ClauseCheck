"""YAML dataset loader for the curated 20-case compliance evaluation corpus."""

from __future__ import annotations

from pathlib import Path

import yaml

from domain.entities.evaluation import EvalDataset


def load_eval_dataset(path: Path) -> EvalDataset:
    """Load and validate the 20-case evaluation YAML strictly via yaml.safe_load."""
    raw_text = path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw_text)
    return EvalDataset.model_validate(parsed)
