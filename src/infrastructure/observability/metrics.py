"""Thread-safe in-memory security and audit telemetry counters."""

from __future__ import annotations

import threading
from typing import Final

TRACKED_SECURITY_COUNTERS: Final[tuple[str, ...]] = (
    "audit_requests_total",
    "audit_short_circuited_total",
    "auth_failures_total",
    "rate_limited_total",
    "prompt_breakout_neutralized_total",
    "citation_retries_total",
    "citation_rejected_total",
)

EXTENDED_SECURITY_COUNTERS: Final[tuple[str, ...]] = (
    "tenant_403_total",
    "auth_store_503_total",
    "allowlist_422_total",
    "ast_dos_total",
    "ssrf_blocked_total",
    "admin_change_total",
    "telemetry_scrubber_dropped_total",
    "siem_delivery_failed_total",
    "siem_queue_dropped_total",
)

_EVENT_TYPE_TO_COUNTERS: Final[dict[str, tuple[str, ...]]] = {
    "auth_401": ("auth_failures_total",),
    "auth_store_503": ("auth_failures_total", "auth_store_503_total"),
    "tenant_403": ("auth_failures_total", "tenant_403_total"),
    "allowlist_422": ("allowlist_422_total",),
    "rate_limit_429": ("rate_limited_total",),
    "ssrf_blocked": ("ssrf_blocked_total",),
    "ast_dos": ("ast_dos_total",),
    "prompt_injection": ("prompt_breakout_neutralized_total",),
    "citation_quarantined": ("citation_rejected_total",),
    "admin_change": ("admin_change_total",),
}


class SecurityMetricsRegistry:
    """In-memory counter registry tracking security and grounding events without PII."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {name: 0 for name in TRACKED_SECURITY_COUNTERS}

    def increment(self, counter_name: str, *, amount: int = 1) -> None:
        """Increment a tracked security counter safely."""
        if amount < 0:
            raise ValueError("Counter increment amount must be >= 0.")
        with self._lock:
            self._counters[counter_name] = self._counters.get(counter_name, 0) + amount

    def record_event_type(self, event_type: str, *, amount: int = 1) -> None:
        """Map a bounded SecurityEventType onto corresponding registry counters."""
        targets = _EVENT_TYPE_TO_COUNTERS.get(event_type, (f"{event_type}_total",))
        for counter_name in targets:
            self.increment(counter_name, amount=amount)

    def snapshot(self) -> dict[str, int]:
        """Return a shallow immutable copy of all counter values."""
        with self._lock:
            return dict(self._counters)
