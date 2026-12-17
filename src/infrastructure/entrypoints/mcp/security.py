"""Dual-transport MCP workspace confinement, stdio stderr isolation, and auth guards."""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Final

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import ResourceSecurity
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl, SecretStr
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from domain.exceptions import MCPBoundaryError
from domain.ports.telemetry import SecurityAuditEvent, TelemetryPort
from infrastructure.config import (
    MCPSettings,
    ObservabilitySettings,
    OidcAuthSettings,
    SecuritySettings,
)
from infrastructure.entrypoints.api.security import InMemoryRateLimiter, resolve_client_ip
from infrastructure.observability.scrubber import pseudonymize_identifier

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


def build_remote_auth_settings(
    mcp_settings: MCPSettings,
    oidc_settings: OidcAuthSettings,
) -> AuthSettings:
    """Build MCP 2.x AuthSettings from validated OidcAuthSettings or local coordinates."""
    issuer = oidc_settings.oidc_issuer or "https://issuer.clausecheck.invalid"
    has_explicit_resource_url = bool(oidc_settings.oidc_resource_server_url)
    resource_url = oidc_settings.oidc_resource_server_url or (
        f"http://{mcp_settings.mcp_host}:{mcp_settings.mcp_port}"
        f"{mcp_settings.mcp_streamable_http_path}"
    )
    return AuthSettings(
        issuer_url=AnyHttpUrl(issuer),
        resource_server_url=AnyHttpUrl(resource_url),
        required_scopes=list(oidc_settings.oidc_required_scopes) or None,
        validate_token_resource=has_explicit_resource_url,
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
            "Remote streamable_http MCP transport requires a TokenVerifier or OIDC in production."
        )


class RemoteMCPRateLimitMiddleware(BaseHTTPMiddleware):
    """Per-tenant (and pre-auth IP fallback) rate limiter for remote streamable_http MCP."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        mcp_path: str,
        tenant_limiter: InMemoryRateLimiter,
        preauth_limiter: InMemoryRateLimiter,
        telemetry: TelemetryPort,
        trusted_proxies: tuple[str, ...] = (),
        hmac_key: SecretStr | None = None,
    ) -> None:
        super().__init__(app)
        self._mcp_path = mcp_path
        self._tenant_limiter = tenant_limiter
        self._preauth_limiter = preauth_limiter
        self._telemetry = telemetry
        self._trusted_proxies = trusted_proxies
        self._hmac_key = hmac_key

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.url.path != self._mcp_path:
            return await call_next(request)

        client_ip = resolve_client_ip(request, self._trusted_proxies)
        ip_hash = pseudonymize_identifier(client_ip, hmac_key=self._hmac_key, fallback="local")

        access_token = get_access_token()
        bound_tenant: str | None = None
        if access_token is not None and isinstance(access_token.claims, dict):
            raw_tenant = access_token.claims.get("tenant_id")
            if isinstance(raw_tenant, str) and raw_tenant.strip():
                bound_tenant = raw_tenant.strip()

        if bound_tenant is not None:
            allowed, retry_after = self._tenant_limiter.check_and_record(f"tenant:{bound_tenant}")
            actor_hash = pseudonymize_identifier(
                bound_tenant, hmac_key=self._hmac_key, fallback="global"
            )
            tenant_hash = actor_hash
        else:
            allowed, retry_after = self._preauth_limiter.check_and_record(f"ip:{client_ip}")
            actor_hash = "anonymous"
            tenant_hash = "global"

        if not allowed:
            self._telemetry.record_security_event(event_type="rate_limit_429")
            self._telemetry.emit_security_audit(
                SecurityAuditEvent(
                    event_type="security.rate_limited",
                    severity="HIGH",
                    surface="mcp",
                    actor_hash=actor_hash,
                    tenant_hash=tenant_hash,
                    source_ip_hash=ip_hash,
                    target_resource=self._mcp_path,
                    outcome="BLOCKED",
                    metadata={"retry_after": retry_after, "transport": "streamable_http"},
                )
            )
            return JSONResponse(
                status_code=429,
                content={
                    "jsonrpc": "2.0",
                    "error": {"code": -32029, "message": "Rate limit exceeded. Retry later."},
                    "id": None,
                },
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)
