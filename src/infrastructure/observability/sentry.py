"""Hardened Sentry error & APM adapter with fail-closed scrubbing."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any, Final

import sentry_sdk
from pydantic import SecretStr
from sentry_sdk.utils import BadDsn, event_from_exception

from domain.ports.telemetry import ScrubberChannel
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.scrubber import safe_scrub, scrub_mapping, scrub_text

_logger = logging.getLogger(__name__)

_SENSITIVE_HEADERS: Final[frozenset[str]] = frozenset(
    {"x-api-key", "authorization", "cookie", "set-cookie"}
)


class SentryTelemetryAdapter:
    """Isolated hardened sentry_sdk.Client wrapper disabling PII and local frame variables."""

    def __init__(
        self,
        *,
        dsn: SecretStr,
        traces_sample_rate: float = 0.0,
        environment: str = "production",
        metrics: SecurityMetricsRegistry | None = None,
        on_scrubber_drop: Callable[[ScrubberChannel], None] | None = None,
        transport: Any = None,
    ) -> None:
        self._metrics = metrics
        self._on_scrubber_drop = on_scrubber_drop
        hardened_data_collection: dict[str, Any] = {
            "user_info": False,
            "cookies": {"mode": "allowlist", "allowlist": []},
            "http_headers": {"mode": "allowlist", "allowlist": []},
            "http_bodies": [],
            "url_query_params": {"mode": "allowlist", "allowlist": []},
            "stack_frame_variables": False,
            "frame_context_lines": 0,
            "database_query_data": False,
            "queues": False,
        }
        self._options: dict[str, object] = {
            "send_default_pii": False,
            "include_local_variables": False,
            "max_request_body_size": "never",
            "data_collection": hardened_data_collection,
            "traces_sample_rate": traces_sample_rate,
            "environment": environment,
        }
        client_kwargs: dict[str, Any] = {
            "dsn": dsn.get_secret_value(),
            "default_integrations": False,
            "auto_enabling_integrations": False,
            "data_collection": hardened_data_collection,
            "max_request_body_size": "never",
            "traces_sample_rate": traces_sample_rate,
            "environment": environment,
            "max_breadcrumbs": 20,
            "shutdown_timeout": 1.0,
            "before_send": self._before_send,
            "before_send_span": self._before_send,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client: sentry_sdk.Client | None = None
        self._enabled: bool = False
        try:
            self._client = sentry_sdk.Client(**client_kwargs)
            self._enabled = True
        except (BadDsn, ValueError, Exception) as exc:
            self._client = None
            self._enabled = False
            safe_err = scrub_text(str(exc))
            _logger.warning(
                "Sentry initialization failed (%s: %s); Sentry telemetry disabled.",
                type(exc).__name__,
                safe_err,
            )

    @property
    def enabled(self) -> bool:
        """Return whether the Sentry client initialized cleanly."""
        return self._enabled

    @property
    def client_options(self) -> dict[str, object]:
        """Expose hardened client flags for verification tests."""
        return dict(self._options)

    def _record_drop(self, channel: ScrubberChannel) -> None:
        if self._metrics is not None:
            self._metrics.increment("telemetry_scrubber_dropped_total")
        if self._on_scrubber_drop is not None:
            self._on_scrubber_drop(channel)

    def _strip_http_secrets(self, obj: Any) -> Any:
        if isinstance(obj, Mapping):
            sanitized: dict[str, Any] = {}
            for k, v in obj.items():
                key_str = str(k)
                if key_str in {"request", "request_meta"} and isinstance(v, Mapping):
                    req_copy = dict(v)
                    req_copy.pop("data", None)
                    req_copy.pop("cookies", None)
                    headers = req_copy.get("headers")
                    if isinstance(headers, Mapping):
                        req_copy["headers"] = {
                            str(hk): ("[REDACTED]" if str(hk).lower() in _SENSITIVE_HEADERS else hv)
                            for hk, hv in headers.items()
                        }
                    sanitized[key_str] = req_copy
                else:
                    sanitized[key_str] = self._strip_http_secrets(v)
            return sanitized
        if isinstance(obj, list):
            return [self._strip_http_secrets(item) for item in obj]
        return obj

    def _before_send(self, event: Any, hint: Any) -> Any:
        _ = hint
        if not isinstance(event, Mapping):
            return None
        stripped = self._strip_http_secrets(dict(event))
        ok, scrubbed = safe_scrub(
            scrub_mapping,
            stripped,
            channel="sentry",
            on_drop=self._record_drop,
        )
        if not ok or not isinstance(scrubbed, dict):
            return None
        return scrubbed

    def capture_exception(
        self,
        exc: BaseException,
        *,
        context: Mapping[str, object] | None = None,
    ) -> None:
        """Capture an exception into the isolated Sentry client with fail-closed scrubbing."""
        if self._client is None:
            return
        ok_msg, safe_msg = safe_scrub(
            scrub_text,
            str(exc),
            channel="sentry",
            on_drop=self._record_drop,
        )
        if not ok_msg:
            return

        safe_ctx: dict[str, Any] = {}
        if context:
            ok_ctx, scrubbed_ctx = safe_scrub(
                scrub_mapping,
                dict(context),
                channel="sentry",
                on_drop=self._record_drop,
            )
            if not ok_ctx or not isinstance(scrubbed_ctx, dict):
                return
            stripped_ctx = self._strip_http_secrets(scrubbed_ctx)
            safe_ctx = stripped_ctx if isinstance(stripped_ctx, dict) else {}

        try:
            scope = sentry_sdk.Scope(client=self._client)
            if safe_ctx:
                scope.set_context("clausecheck", safe_ctx)
                if isinstance(safe_ctx.get("request"), Mapping):
                    scope.set_extra("request_meta", safe_ctx["request"])
            sanitized_exc = RuntimeError(f"{type(exc).__name__}: {safe_msg}")
            event, hint = event_from_exception(sanitized_exc)
            if safe_ctx:
                event["extra"] = {"clausecheck": safe_ctx}
                if isinstance(safe_ctx.get("request"), Mapping):
                    event["request"] = dict(safe_ctx["request"])
            self._client.capture_event(event, hint=hint, scope=scope)
        except Exception:
            # Fail-open for availability if Sentry transport fails.
            pass

    def flush(self) -> None:
        """Flush buffered Sentry events best-effort."""
        if self._client is None:
            return
        try:
            self._client.flush(timeout=1.0)
        except Exception:
            pass

    def shutdown(self) -> None:
        """Close isolated Sentry client cleanly."""
        if self._client is None:
            return
        try:
            self._client.close(timeout=1.0)
        except Exception:
            pass
