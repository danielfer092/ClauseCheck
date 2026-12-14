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

    def snapshot(self) -> dict[str, int]:
        """Return a shallow immutable copy of all counter values."""
        with self._lock:
            return dict(self._counters)
