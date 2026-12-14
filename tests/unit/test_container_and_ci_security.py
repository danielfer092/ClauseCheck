"""Unit tests for hardened multi-stage Dockerfile, .dockerignore, and DevSecOps CI."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_dockerfile_is_multi_stage_non_root_and_production_default() -> None:
    """Verify Dockerfile uses multi-stage builder, non-root USER, and production env."""
    dockerfile_path = PROJECT_ROOT / "Dockerfile"
    assert dockerfile_path.exists(), "Dockerfile must exist at repository root."
    content = dockerfile_path.read_text(encoding="utf-8")

    assert "AS builder" in content
    assert content.count("FROM ") >= 2
    assert "ENVIRONMENT=production" in content
    runtime_stage = content.split("AS runtime", maxsplit=1)[1]
    assert "apt-get upgrade -y" in runtime_stage
    assert "rm -rf /var/lib/apt/lists/*" in runtime_stage
    assert "USER " in content
    user_lines = [line.strip() for line in content.splitlines() if line.strip().startswith("USER ")]
    assert user_lines
    assert not any(line.endswith("root") or line.endswith("0") for line in user_lines)
    assert "HEALTHCHECK " in content


def test_dockerignore_excludes_secrets_git_tests_and_caches() -> None:
    """Verify .dockerignore excludes sensitive and non-runtime paths."""
    dockerignore_path = PROJECT_ROOT / ".dockerignore"
    assert dockerignore_path.exists(), ".dockerignore must exist at repository root."
    lines = {
        line.strip().rstrip("/")
        for line in dockerignore_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (".env", ".env.*", ".git", "tests", "specs", ".venv"):
        assert required in lines, f"Missing .dockerignore entry: {required}"
    assert any("__pycache__" in entry for entry in lines)


def test_pyproject_declares_bandit_and_pip_audit_in_dev_dependencies() -> None:
    """Verify pyproject.toml includes bandit and pip-audit in dev optional dependencies."""
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev_deps = pyproject["project"]["optional-dependencies"]["dev"]
    joined = " ".join(dev_deps).lower()
    assert "bandit" in joined
    assert "pip-audit" in joined


def test_ci_workflow_enforces_bandit_pip_audit_and_trivy_container_scan() -> None:
    """Verify .github/workflows/ci.yml runs bandit, pip-audit --strict, and Trivy scan."""
    ci_data = yaml.safe_load((PROJECT_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    security_job = ci_data["jobs"]["security"]
    steps = security_job["steps"]

    run_commands = "\n".join(str(step.get("run", "")) for step in steps)
    uses_actions = [str(step.get("uses", "")) for step in steps if step.get("uses")]

    assert "bandit -c pyproject.toml -r src -ll" in run_commands
    assert "pip-audit" in run_commands
    assert "--strict" in run_commands
    assert "docker build" in run_commands
    assert any("aquasecurity/trivy-action@" in action for action in uses_actions)

    trivy_steps = [
        s for s in steps if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    ]
    assert len(trivy_steps) == 1
    trivy_with = trivy_steps[0]["with"]
    assert trivy_with["exit-code"] == "1"
    assert "HIGH" in trivy_with["severity"]
    assert "CRITICAL" in trivy_with["severity"]
