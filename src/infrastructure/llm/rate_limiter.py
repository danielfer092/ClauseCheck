"""Proactive outbound RPM token-bucket limiter and jittered backoff for LLM/Embedding adapters."""

from __future__ import annotations

import asyncio
import math
import random
import re
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import TypeVar

import httpx

T = TypeVar("T")

ClockFn = Callable[[], float]
AsyncSleepFn = Callable[[float], Awaitable[None]]
JitterRngFn = Callable[[float, float], float]


@dataclass(frozen=True, slots=True)
class OutboundRateLimiterConfig:
    """Typed parameters governing proactive RPM pacing and jittered 429 backoff."""

    rpm_limit: int = 60
    burst_capacity: int = 10
    max_retries: int = 3
    base_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 8.0
    jitter_ratio: float = 0.25
    max_server_retry_delay_seconds: float = 65.0


_PLEASE_RETRY_PATTERN = re.compile(r"please retry in\s+(\d+(?:\.\d+)?)s", re.IGNORECASE)
_RETRY_DELAY_PATTERN = re.compile(
    r"retrydelay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)s?", re.IGNORECASE
)


def _iter_exception_chain(exc: BaseException, *, max_depth: int = 5) -> Iterator[BaseException]:
    """Yield exc followed by bounded unique __cause__/__context__ chain entries."""
    seen: set[int] = set()
    current: BaseException | None = exc
    for _ in range(max_depth):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        yield current
        current = current.__cause__ if current.__cause__ is not None else current.__context__


def _parse_positive_finite_float(raw: str) -> float | None:
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(value) or value <= 0.0:
        return None
    return value


def _extract_raw_retry_after_seconds(exc: BaseException) -> float | None:
    """Extract raw positive retry delay in seconds from Retry-After headers or body hints."""
    for current in _iter_exception_chain(exc):
        if isinstance(current, httpx.HTTPStatusError):
            header = current.response.headers.get("Retry-After")
            if header is not None:
                parsed = _parse_positive_finite_float(header)
                if parsed is not None:
                    return parsed

        text = str(current)[:2000]
        for pattern in (_PLEASE_RETRY_PATTERN, _RETRY_DELAY_PATTERN):
            match = pattern.search(text)
            if match is not None:
                parsed = _parse_positive_finite_float(match.group(1))
                if parsed is not None:
                    return parsed
    return None


def extract_retry_after_seconds(
    exc: BaseException,
    *,
    max_delay_seconds: float = 65.0,
) -> float | None:
    """Extract server-advised retry delay clamped to max_delay_seconds."""
    if max_delay_seconds <= 0.0:
        return None
    raw = _extract_raw_retry_after_seconds(exc)
    if raw is None:
        return None
    return min(max_delay_seconds, raw)


def is_daily_or_unrecoverable_quota_error(
    exc: BaseException,
    *,
    max_delay_seconds: float = 65.0,
) -> bool:
    """Detect daily quota exhaustion or multi-hour retry delays that retries cannot outwait."""
    for current in _iter_exception_chain(exc):
        msg = str(current)[:2000].lower()
        if "per day" in msg or "requestsperday" in msg or "perday" in msg:
            return True

    raw_delay = _extract_raw_retry_after_seconds(exc)
    return raw_delay is not None and raw_delay > max_delay_seconds


def is_quota_or_rate_limit_error(exc: BaseException) -> bool:
    """Detect upstream HTTP 429, ResourceExhausted, or RateLimitError across providers."""
    for current in _iter_exception_chain(exc):
        if isinstance(current, httpx.HTTPStatusError):
            if current.response.status_code == 429:
                return True
            continue

        status_code = getattr(current, "status_code", None) or getattr(current, "code", None)
        if status_code == 429:
            return True

        name = type(current).__name__.lower()
        if any(marker in name for marker in ("resourceexhausted", "ratelimit", "toomanyrequests")):
            return True

        msg = str(current)[:2000].lower()
        if "429" in msg or "resource_exhausted" in msg or "rate limit" in msg:
            return True
    return False


class AsyncOutboundRateLimiter:
    """Token-bucket RPM pacer + exponential backoff with bounded jitter."""

    def __init__(
        self,
        config: OutboundRateLimiterConfig,
        *,
        clock: ClockFn = time.monotonic,
        sleeper: AsyncSleepFn = asyncio.sleep,
        rng: JitterRngFn = random.uniform,
    ) -> None:
        if config.rpm_limit < 1 or config.burst_capacity < 1:
            raise ValueError("rpm_limit and burst_capacity must be >= 1.")
        self._config = config
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng
        self._rate_per_second = config.rpm_limit / 60.0
        self._capacity = float(config.burst_capacity)
        self._tokens = float(config.burst_capacity)
        self._last_refill = clock()
        self._lock = asyncio.Lock()

    @property
    def config(self) -> OutboundRateLimiterConfig:
        """Return immutable limiter configuration."""
        return self._config

    async def acquire(self, tokens: float = 1.0) -> float:
        """Acquire token-bucket capacity, sleeping via injected sleeper if exhausted."""
        if tokens <= 0.0:
            return 0.0

        wait_seconds = 0.0
        async with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate_per_second)
            self._last_refill = now
            if self._tokens >= tokens:
                self._tokens -= tokens
                return 0.0
            deficit = tokens - self._tokens
            wait_seconds = deficit / self._rate_per_second
            self._tokens -= tokens

        await self._sleeper(wait_seconds)
        return wait_seconds

    def compute_backoff_seconds(self, attempt_index: int) -> float:
        """Compute bounded exponential backoff plus bounded jitter for attempt >= 0."""
        exp_delay = float(
            min(
                self._config.max_backoff_seconds,
                self._config.base_backoff_seconds * float(2**attempt_index),
            )
        )
        jitter_span = exp_delay * self._config.jitter_ratio
        if jitter_span <= 0.0:
            return exp_delay
        # Keep secret-free jitter deterministic/testable via injectable rng
        return float(exp_delay + max(0.0, self._rng(0.0, jitter_span)))

    async def execute(
        self,
        operation: Callable[[], Awaitable[T]],
        *,
        tokens: float = 1.0,
        non_retryable: tuple[type[BaseException], ...] = (),
    ) -> T:
        """Acquire RPM budget and run operation with jittered backoff on quota/429 errors."""
        total_attempts = self._config.max_retries + 1
        for attempt in range(total_attempts):
            await self.acquire(tokens=tokens)
            try:
                return await operation()
            except non_retryable:
                raise
            except Exception as exc:
                if is_daily_or_unrecoverable_quota_error(
                    exc,
                    max_delay_seconds=self._config.max_server_retry_delay_seconds,
                ):
                    raise
                if attempt + 1 < total_attempts and is_quota_or_rate_limit_error(exc):
                    delay = self.compute_backoff_seconds(attempt)
                    server_delay = extract_retry_after_seconds(
                        exc,
                        max_delay_seconds=self._config.max_server_retry_delay_seconds,
                    )
                    if server_delay is not None:
                        delay = max(delay, server_delay)
                    await self._sleeper(delay)
                    continue
                raise
        raise RuntimeError("AsyncOutboundRateLimiter retry loop terminated unexpectedly.")
