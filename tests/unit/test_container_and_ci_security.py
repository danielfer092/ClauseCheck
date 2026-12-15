"""Unit tests for hardened multi-stage Dockerfile, .dockerignore, and DevSecOps CI."""

from __future__ import annotations

import json
import re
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


def test_mcp_client_templates_and_env_example_are_valid_and_secret_free() -> None:
    """Verify docs/mcp/ templates and .env.example contain no secrets or user paths."""
    template_paths = [
        PROJECT_ROOT / "docs" / "mcp" / "claude-code.mcp.json",
        PROJECT_ROOT / "docs" / "mcp" / "opencode.json",
        PROJECT_ROOT / "docs" / "mcp" / "cursor-antigravity.mcp.json",
    ]
    for path in template_paths:
        assert path.exists(), f"Missing MCP client template: {path}"
        raw = path.read_text(encoding="utf-8")
        assert "C:\\Users" not in raw
        assert "/Users/" not in raw
        assert "/home/" not in raw
        assert "AIza" not in raw
        assert "gsk_" not in raw
        parsed = json.loads(raw)
        serialized = json.dumps(parsed)
        assert "infrastructure.entrypoints.mcp.server" in serialized
        assert "MCP_ALLOWED_ROOT" in serialized

    assert (PROJECT_ROOT / "docs" / "mcp" / "README.md").exists()
    env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in ("MCP_TRANSPORT=", "MCP_ALLOWED_ROOT=", "MCP_ALLOW_LOCAL_ARTIFACT_WRITES="):
        assert key in env_example


def test_reusable_compliance_workflow_and_composite_action_security() -> None:
    """Verify SHA-40 pinning, minimal permissions, env:-bound inputs, and idempotent PR marker."""
    sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")

    action_path = PROJECT_ROOT / ".github" / "actions" / "clausecheck-audit" / "action.yml"
    workflow_path = PROJECT_ROOT / ".github" / "workflows" / "compliance-gate.yml"
    assert action_path.exists(), "Composite GitHub Action must exist."
    assert workflow_path.exists(), "Reusable compliance-gate workflow must exist."

    action_raw = action_path.read_text(encoding="utf-8")
    action_data = yaml.safe_load(action_raw)
    assert action_data["runs"]["using"] == "composite"
    for step in action_data["runs"]["steps"]:
        run_block = str(step.get("run", ""))
        assert "${{ inputs." not in run_block
        assert "${{ github.event." not in run_block

    workflow_raw = workflow_path.read_text(encoding="utf-8")
    workflow_data = yaml.safe_load(workflow_raw)
    # PyYAML parses unquoted 'on:' as boolean True
    triggers = workflow_data.get("on", workflow_data.get(True))
    assert "workflow_call" in triggers
    assert "pull_request_target" not in triggers

    perms = workflow_data["permissions"]
    assert perms == {
        "contents": "read",
        "security-events": "write",
        "pull-requests": "write",
    }

    job = workflow_data["jobs"]["compliance-gate"]
    steps = job["steps"]
    for step in steps:
        run_block = str(step.get("run", ""))
        assert "${{ inputs." not in run_block
        assert "${{ github.event." not in run_block
        uses = step.get("uses")
        if uses and not str(uses).startswith("./"):
            assert sha_pin_re.fullmatch(str(uses).strip()), f"Action not SHA-40 pinned: {uses}"
        if uses and str(uses).startswith("actions/checkout@"):
            assert step.get("with", {}).get("persist-credentials") is False

    upload_steps = [
        s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")
    ]
    assert len(upload_steps) == 1
    assert "always()" in str(upload_steps[0].get("if", ""))
    assert "<!-- clausecheck-compliance-summary -->" in workflow_raw
