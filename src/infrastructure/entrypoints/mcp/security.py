"""Dual-transport MCP workspace confinement, stdio stderr isolation, and auth guards."""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path
from typing import Final

from mcp.server.auth.provider import TokenVerifier
from mcp.server.mcpserver import ResourceSecurity
from mcp.server.transport_security import TransportSecuritySettings

from domain.exceptions import MCPBoundaryError
from infrastructure.config import MCPSettings, ObservabilitySettings, SecuritySettings

_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


def _check_no_escaping_symlinks(candidate: Path, root_resolved: Path) -> None:
    """Walk path components from allowed_root down to candidate and block symlink escapes."""
    try:
        rel_parts = candidate.relative_to(root_resolved).parts
    except ValueError:
        # Candidate is already outside root_resolved lexically
        if candidate != root_resolved:
            raise MCPBoundaryError("Target path is outside the authorized MCP workspace.") from None
        return

    current = root_resolved
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            try:
                resolved_link = current.resolve(strict=False)
            except OSError as exc:
                raise MCPBoundaryError(
                    "Target path contains an unresolvable symlink outside the MCP workspace."
                ) from exc
            if not resolved_link.is_relative_to(root_resolved):
                raise MCPBoundaryError(
                    "Target path contains a symlink escaping the authorized MCP workspace."
                )


def resolve_confined_workspace_path(raw_path: str, allowed_root: Path) -> Path:
    """Resolve raw_path strictly inside allowed_root and verify it is an existing directory."""
    if not isinstance(raw_path, str) or _CONTROL_CHARS_RE.search(raw_path):
        raise MCPBoundaryError("Repository path contains invalid control characters.")

    trimmed = raw_path.strip()
    if not trimmed:
        raise MCPBoundaryError("Repository path must not be empty.")

    try:
        root_resolved = allowed_root.resolve(strict=True)
    except OSError as exc:
        raise MCPBoundaryError("Authorized MCP workspace root does not exist.") from exc

    raw_candidate = Path(trimmed)
    candidate = raw_candidate if raw_candidate.is_absolute() else (root_resolved / raw_candidate)

    # Check lexical/symlink containment before final strict resolution
    try:
        norm_candidate = Path(os_abspath_norm(candidate))
        if not norm_candidate.is_relative_to(root_resolved):
            raise MCPBoundaryError("Repository path is outside the authorized MCP workspace.")
    except MCPBoundaryError:
        raise
    except Exception as exc:
        raise MCPBoundaryError("Repository path failed workspace boundary validation.") from exc

    _check_no_escaping_symlinks(norm_candidate, root_resolved)

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise MCPBoundaryError("Target repository directory does not exist.") from exc

    if not resolved.is_relative_to(root_resolved) or not resolved.is_dir():
        raise MCPBoundaryError("Repository path must be a directory inside the MCP workspace.")

    return resolved


def os_abspath_norm(path: Path) -> str:
    """Normalize lexical path segments without resolving symlinks."""
    return os.path.normpath(os.path.abspath(str(path)))


def resolve_confined_output_file(raw_path: str, allowed_root: Path) -> Path:
    """Resolve an artifact output path strictly within allowed_root (stdio opt-in only)."""
    if not isinstance(raw_path, str) or _CONTROL_CHARS_RE.search(raw_path):
        raise MCPBoundaryError("Output path contains invalid control characters.")

    trimmed = raw_path.strip()
    if not trimmed:
        raise MCPBoundaryError("Output path must not be empty.")

    try:
        root_resolved = allowed_root.resolve(strict=True)
    except OSError as exc:
        raise MCPBoundaryError("Authorized MCP workspace root does not exist.") from exc

    raw_candidate = Path(trimmed)
    candidate = raw_candidate if raw_candidate.is_absolute() else (root_resolved / raw_candidate)
    norm_candidate = Path(os_abspath_norm(candidate))
    if not norm_candidate.is_relative_to(root_resolved):
        raise MCPBoundaryError("Output path is outside the authorized MCP workspace.")

    _check_no_escaping_symlinks(norm_candidate, root_resolved)
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved):
        raise MCPBoundaryError("Output path escaped the authorized MCP workspace.")
    return resolved


def enforce_stdio_stderr_isolation(obs_settings: ObservabilitySettings) -> ObservabilitySettings:
    """Force all logs and SecurityAuditEmitter to stderr to protect JSON-RPC stdout."""
    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        if isinstance(handler, logging.StreamHandler) and handler.stream is sys.stdout:
            handler.setStream(sys.stderr)

    for logger_obj in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(logger_obj, logging.Logger):
            for handler in logger_obj.handlers:
                if isinstance(handler, logging.StreamHandler) and handler.stream is sys.stdout:
                    handler.setStream(sys.stderr)

    if not root_logger.handlers:
        logging.basicConfig(level=logging.INFO, stream=sys.stderr, force=False)

    return obs_settings.model_copy(update={"security_audit_stream": "stderr"})


def build_resource_security() -> ResourceSecurity:
    """Build strict MCP 2.x ResourceSecurity settings."""
    return ResourceSecurity(
        reject_path_traversal=True,
        reject_absolute_paths=True,
        reject_null_bytes=True,
    )


def build_remote_transport_security(mcp_settings: MCPSettings) -> TransportSecuritySettings:
    """Build DNS-rebinding and Origin protection for remote streamable_http MCP transport."""
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(mcp_settings.mcp_allowed_hosts),
        allowed_origins=list(mcp_settings.mcp_allowed_origins),
    )


def validate_remote_auth_posture(
    mcp_settings: MCPSettings,
    security_settings: SecuritySettings,
    token_verifier: TokenVerifier | None,
) -> None:
    """Fail closed if remote streamable_http starts in production without a TokenVerifier."""
    if (
        mcp_settings.mcp_transport == "streamable_http"
        and security_settings.environment == "production"
        and token_verifier is None
    ):
        raise MCPBoundaryError(
            "Remote streamable_http MCP transport requires a TokenVerifier in production."
        )
