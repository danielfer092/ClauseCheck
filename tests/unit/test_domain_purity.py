"""AST-based architectural purity tests for the domain layer."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

FORBIDDEN_DOMAIN_IMPORTS: frozenset[str] = frozenset(
    {
        "fastapi",
        "langchain",
        "langgraph",
        "sqlalchemy",
        "asyncpg",
        "pgvector",
        "pydantic_settings",
        "os",
        "sys",
        "subprocess",
        "pathlib",
        "shutil",
        "yaml",
        "httpx",
        "tenacity",
        "dotenv",
    }
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DOMAIN_DIR = PROJECT_ROOT / "src" / "domain"


def find_forbidden_imports(source: str) -> set[str]:
    """Return any forbidden top-level module names imported in Python source."""
    tree = ast.parse(source)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_level = alias.name.split(".")[0]
                if top_level in FORBIDDEN_DOMAIN_IMPORTS:
                    found.add(top_level)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            top_level = node.module.split(".")[0]
            if top_level in FORBIDDEN_DOMAIN_IMPORTS:
                found.add(top_level)
    return found


def test_forbidden_import_detector_catches_synthetic_violations() -> None:
    """Verify the AST helper catches both direct and from-style forbidden imports."""
    sample = (
        "import os\n"
        "import sqlalchemy\n"
        "from pgvector.sqlalchemy import Vector\n"
        "from dotenv import load_dotenv\n"
        "from pydantic import BaseModel\n"
    )
    assert find_forbidden_imports(sample) == {"os", "sqlalchemy", "pgvector", "dotenv"}


def test_domain_package_is_importable_from_src_root() -> None:
    """Ensure the domain package resolves cleanly without manual PYTHONPATH hacks."""
    module = importlib.import_module("domain")
    assert module.__name__ == "domain"


def test_domain_layer_has_zero_forbidden_imports() -> None:
    """Inspect all .py files under src/domain/ for forbidden infrastructure imports."""
    python_files = sorted(DOMAIN_DIR.rglob("*.py"))
    assert python_files, f"Expected Python modules under {DOMAIN_DIR}"

    violations: dict[str, set[str]] = {}
    for file_path in python_files:
        forbidden = find_forbidden_imports(file_path.read_text(encoding="utf-8"))
        if forbidden:
            violations[str(file_path.relative_to(PROJECT_ROOT))] = forbidden

    assert not violations, f"Forbidden imports detected in domain layer: {violations}"
