"""Unit tests for MCPSettings, DefaultTextScrubber, and MCP transport/workspace security."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import pytest

from domain.exceptions import MCPBoundaryError, TenantIsolationViolationError
from domain.ports.compliance_artifacts import TextScrubberPort
from infrastructure.config import MCPSettings, ObservabilitySettings, SecuritySettings
from infrastructure.entrypoints.mcp.security import (
    build_remote_transport_security,
    build_resource_security,
    enforce_stdio_stderr_isolation,
    resolve_confined_output_file,
    resolve_confined_workspace_path,
    validate_remote_auth_posture,
)
from infrastructure.observability.scrubber import DefaultTextScrubber


class _StubTokenVerifier:
    async def verify_token(self, token: str) -> None:
        return None


def test_mcp_settings_defaults_and_validators() -> None:
    """MCPSettings defaults to stdio, loopback host, and rejects unsafe root/path/tenant."""
    settings = MCPSettings()
    assert settings.mcp_transport == "stdio"
    assert settings.mcp_host == "127.0.0.1"
    assert settings.mcp_allow_local_artifact_writes is False
    assert settings.mcp_streamable_http_path == "/mcp"

    with pytest.raises(MCPBoundaryError):
        MCPSettings(mcp_allowed_root="/tmp/bad\x00root")
    with pytest.raises(TenantIsolationViolationError):
        MCPSettings(mcp_default_tenant_id="bad tenant!")
    with pytest.raises(MCPBoundaryError):
        MCPSettings(mcp_streamable_http_path="no-leading-slash")
    with pytest.raises(MCPBoundaryError):
        MCPSettings(mcp_streamable_http_path="/mcp/../admin")


def test_default_text_scrubber_implements_port_and_redacts_secrets() -> None:
    """DefaultTextScrubber satisfies TextScrubberPort and masks credentials."""
    scrubber = DefaultTextScrubber()
    assert isinstance(scrubber, TextScrubberPort)
    fake_secret = "AIza" + ("0" * 16)
    redacted = scrubber.scrub(f"Leak token {fake_secret}")
    assert fake_secret not in redacted
    assert "[REDACTED]" in redacted


def test_resolve_confined_workspace_path_blocks_traversal_control_chars_and_symlinks(
    tmp_path: Path,
) -> None:
    """Local path confinement accepts valid subdirs and blocks traversal/symlinks."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sub = workspace / "repo_a"
    sub.mkdir()
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    file_target = workspace / "not_a_dir.py"
    file_target.write_text("print(1)\n", encoding="utf-8")

    assert resolve_confined_workspace_path(".", workspace) == workspace.resolve()
    assert resolve_confined_workspace_path("repo_a", workspace) == sub.resolve()
    assert resolve_confined_workspace_path(str(sub), workspace) == sub.resolve()

    for bad_path in (
        "",
        "   ",
        "repo_a\x00evil",
        "../outside_secret",
        str(outside),
        str(file_target),
    ):
        with pytest.raises(MCPBoundaryError) as exc_info:
            resolve_confined_workspace_path(bad_path, workspace)
        assert str(outside) not in str(exc_info.value)

    escape_link = workspace / "escape_link"
    try:
        os.symlink(outside, escape_link, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host.")

    with pytest.raises(MCPBoundaryError):
        resolve_confined_workspace_path("escape_link", workspace)


def test_check_no_escaping_symlinks_rejects_escape_deterministically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Symlink escape check fails closed even when OS symlink creation is restricted."""
    from infrastructure.entrypoints.mcp import security as mcp_sec

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sub = workspace / "linked_sub"
    sub.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def _fake_is_symlink(self: Path) -> bool:
        if self.name == "linked_sub":
            return True
        return orig_is_symlink(self)

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "linked_sub":
            return outside
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    monkeypatch.setattr(Path, "resolve", _fake_resolve)

    with pytest.raises(MCPBoundaryError):
        mcp_sec.resolve_confined_workspace_path("linked_sub", workspace)


def test_resolve_confined_output_file_prevents_escape(tmp_path: Path) -> None:
    """Output file resolution rejects traversal and external paths."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    allowed = resolve_confined_output_file("reports/out.sarif", workspace)
    assert allowed == (workspace / "reports" / "out.sarif").resolve()

    with pytest.raises(MCPBoundaryError):
        resolve_confined_output_file("../escape.sarif", workspace)
    with pytest.raises(MCPBoundaryError):
        resolve_confined_output_file("reports/out\x00.sarif", workspace)


def test_enforce_stdio_stderr_isolation_and_remote_security_builders() -> None:
    """Forces SecurityAuditEmitter and stdout logging handlers to stderr; builds remote guards."""
    obs = ObservabilitySettings(security_audit_stream="stdout")
    isolated_obs = enforce_stdio_stderr_isolation(obs)
    assert isolated_obs.security_audit_stream == "stderr"

    test_logger = logging.getLogger("clausecheck.test.mcp.stdio")
    stdout_handler = logging.StreamHandler(sys.stdout)
    test_logger.addHandler(stdout_handler)
    try:
        enforce_stdio_stderr_isolation(obs)
        assert stdout_handler.stream is sys.stderr
    finally:
        test_logger.removeHandler(stdout_handler)

    res_sec = build_resource_security()
    assert res_sec.reject_path_traversal is True
    assert res_sec.reject_absolute_paths is True
    assert res_sec.reject_null_bytes is True

    mcp_settings = MCPSettings(mcp_transport="streamable_http")
    transport_sec = build_remote_transport_security(mcp_settings)
    assert transport_sec.enable_dns_rebinding_protection is True

    with pytest.raises(MCPBoundaryError):
        validate_remote_auth_posture(
            mcp_settings,
            SecuritySettings(environment="production"),
            token_verifier=None,
        )
    validate_remote_auth_posture(
        mcp_settings,
        SecuritySettings(environment="production"),
        token_verifier=_StubTokenVerifier(),  # type: ignore[arg-type]
    )
    validate_remote_auth_posture(
        MCPSettings(mcp_transport="stdio"),
        SecuritySettings(environment="production"),
        token_verifier=None,
    )
