"""HTTP API security middleware, constant-time API-key auth, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Sequence

from fastapi import Request, Response
from pydantic import SecretStr
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from domain.entities.audit import validate_tenant_id
from domain.exceptions import AuditEngineError

_DEFENSIVE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'",
    "Referrer-Policy": "no-referrer",
}


_HSTS_VALUE = "max-age=63072000; includeSubDomains"


def resolve_client_ip(request: Request, trusted_proxies: Sequence[str] = ()) -> str:
    """Resolve client IP, honoring X-Forwarded-For only when peer is a trusted proxy."""
    peer_ip = request.client.host.strip() if request.client and request.client.host else "unknown"
    if not trusted_proxies or peer_ip == "unknown":
        return peer_ip

    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw_entry in trusted_proxies:
        cleaned = raw_entry.strip()
        if not cleaned:
            continue
        try:
            networks.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue

    if not networks or not any(peer_addr in net for net in networks):
        return peer_ip

    xff = request.headers.get("x-forwarded-for", "")
    if not xff.strip():
        return peer_ip

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            hop_addr = ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not any(hop_addr in net for net in networks):
            return str(hop_addr)
    return peer_ip


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive OWASP security headers to every HTTP response."""

    def __init__(self, app: ASGIApp, *, enable_hsts: bool = False) -> None:
        super().__init__(app)
        self._enable_hsts = enable_hsts

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        for header_name, header_value in _DEFENSIVE_HEADERS.items():
            response.headers[header_name] = header_value
        if self._enable_hsts:
            response.headers["Strict-Transport-Security"] = _HSTS_VALUE
        return response


class ApiKeyAuthenticator:
    """Constant-time X-API-Key authenticator bound to allowed tenant identifiers."""

    def __init__(
        self,
        *,
        api_keys_json: SecretStr | None,
        environment: str = "production",
        allow_dev_unauthenticated: bool = False,
    ) -> None:
        self._environment = environment
        self._allow_dev_unauthenticated = allow_dev_unauthenticated
        self._key_map: dict[str, str] = {}

        if api_keys_json is None:
            return
        raw = api_keys_json.get_secret_value().strip()
        if not raw:
            return
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AuditEngineError("AUDIT_API_KEYS_JSON must be valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise AuditEngineError("AUDIT_API_KEYS_JSON must be a JSON object mapping key->tenant.")
        for api_key, tenant in parsed.items():
            if not isinstance(api_key, str) or not api_key.strip():
                raise AuditEngineError("API keys in AUDIT_API_KEYS_JSON must be non-empty strings.")
            self._key_map[api_key.strip()] = validate_tenant_id(tenant)

    @property
    def is_configured(self) -> bool:
        """Return True if at least one tenant API key is configured."""
        return bool(self._key_map)

    @property
    def key_count(self) -> int:
        """Return number of configured API keys without exposing key material."""
        return len(self._key_map)

    @property
    def keystore_digest(self) -> str:
        """Return deterministic SHA-256 digest of configured key->tenant bindings."""
        if not self._key_map:
            return "empty"
        payload = json.dumps(
            sorted(
                (
                    hmac.new(
                        b"clausecheck-keystore", k.encode("utf-8"), hashlib.sha256
                    ).hexdigest(),
                    v,
                )
                for k, v in self._key_map.items()
            ),
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    @property
    def allows_unauthenticated_dev(self) -> bool:
        """Return True ONLY in development mode with explicit unauthenticated opt-in."""
        return self._environment == "development" and self._allow_dev_unauthenticated

    def authenticate(self, provided_key: str | None) -> str | None:
        """Verify X-API-Key in constant time and return bound tenant_id or None."""
        if not provided_key or not self._key_map:
            return None
        candidate = provided_key.strip()
        if not candidate:
            return None

        matched_tenant: str | None = None
        for expected_key, tenant_id in self._key_map.items():
            if hmac.compare_digest(candidate, expected_key):
                matched_tenant = tenant_id
        return matched_tenant


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client IP and tenant."""

    def __init__(self, *, max_requests: int = 30, window_seconds: int = 60) -> None:
        if max_requests < 1 or window_seconds < 1:
            raise AuditEngineError("Rate limiter limits must be >= 1.")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check_and_record(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for the given rate-limit bucket key."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                retry_after = max(1, math.ceil(self._window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0
