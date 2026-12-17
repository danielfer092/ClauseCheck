"""Bounded off-host SIEM / WORM security audit shipper (ADR-0006)."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Mapping
from typing import Protocol, runtime_checkable

import httpx
from pydantic import SecretStr

from infrastructure.observability.metrics import SecurityMetricsRegistry


@runtime_checkable
class SiemTransport(Protocol):
    """Minimal HTTP transport protocol for off-host SIEM / WORM JSON ingestion."""

    def post_json(
        self,
        url: str,
        *,
        payload: dict[str, object],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        """Deliver scrubbed JSON payload and return HTTP status code."""
        ...


class _HttpxSiemTransport:
    """Default synchronous httpx transport executed inside SiemHttpShipper worker thread."""

    def __init__(self, timeout_seconds: float) -> None:
        self._client = httpx.Client(
            timeout=httpx.Timeout(
                connect=min(timeout_seconds, 2.0),
                read=timeout_seconds,
                write=timeout_seconds,
                pool=2.0,
            )
        )

    def post_json(
        self,
        url: str,
        *,
        payload: dict[str, object],
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> int:
        response = self._client.post(
            url,
            json=payload,
            headers=dict(headers),
            timeout=timeout_seconds,
        )
        return int(response.status_code)

    def close(self) -> None:
        self._client.close()


class SiemHttpShipper:
    """Bounded async-queue HTTP/WORM JSON audit shipper with backoff and fail-open drop."""

    def __init__(
        self,
        *,
        webhook_url: str,
        api_key: SecretStr | None = None,
        timeout_seconds: float = 2.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.25,
        queue_maxsize: int = 256,
        transport: SiemTransport | None = None,
        metrics: SecurityMetricsRegistry | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._webhook_url = webhook_url.strip()
        self._api_key = api_key
        self._timeout_seconds = max(0.1, timeout_seconds)
        self._max_retries = max(0, max_retries)
        self._backoff_base_seconds = max(0.0, backoff_base_seconds)
        self._metrics = metrics
        self._sleeper = sleeper
        self._owns_transport = transport is None
        self._transport: SiemTransport = (
            transport if transport is not None else _HttpxSiemTransport(self._timeout_seconds)
        )
        self._queue: queue.Queue[dict[str, object] | None] = queue.Queue(
            maxsize=max(1, queue_maxsize)
        )
        self._cond = threading.Condition()
        self._pending = 0
        self._closed = False
        self._worker = threading.Thread(
            target=self._run_worker,
            name="clausecheck-siem-shipper",
            daemon=True,
        )
        self._worker.start()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key is not None:
            secret_val = self._api_key.get_secret_value().strip()
            if secret_val:
                headers["Authorization"] = f"Bearer {secret_val}"
        return headers

    def _deliver_with_retries(self, payload: dict[str, object]) -> bool:
        headers = self._headers()
        attempts = self._max_retries + 1
        for attempt in range(attempts):
            try:
                status = self._transport.post_json(
                    self._webhook_url,
                    payload=payload,
                    headers=headers,
                    timeout_seconds=self._timeout_seconds,
                )
                if 200 <= status < 300:
                    return True
            except Exception:
                pass
            if attempt + 1 < attempts and self._backoff_base_seconds > 0.0:
                delay = self._backoff_base_seconds * (2**attempt)
                try:
                    self._sleeper(delay)
                except Exception:
                    pass
        if self._metrics is not None:
            self._metrics.increment("siem_delivery_failed_total")
        return False

    def _run_worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                self._deliver_with_retries(item)
            except Exception:
                if self._metrics is not None:
                    self._metrics.increment("siem_delivery_failed_total")
            finally:
                with self._cond:
                    self._pending = max(0, self._pending - 1)
                    if self._pending == 0:
                        self._cond.notify_all()
                self._queue.task_done()

    def enqueue(self, scrubbed_payload: dict[str, object]) -> bool:
        """Non-blocking enqueue of an already-scrubbed audit record; drops fail-open if full."""
        with self._cond:
            if self._closed:
                return False
            try:
                self._queue.put_nowait(dict(scrubbed_payload))
            except queue.Full:
                if self._metrics is not None:
                    self._metrics.increment("siem_queue_dropped_total")
                return False
            self._pending += 1
            return True

    def flush(self, timeout_seconds: float = 2.0) -> bool:
        """Wait up to timeout_seconds for queued SIEM events to finish delivery."""
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        with self._cond:
            while self._pending > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return False
                self._cond.wait(timeout=remaining)
            return True

    def close(self, timeout_seconds: float = 2.0) -> None:
        """Flush buffered events best-effort and stop the background worker thread."""
        self.flush(timeout_seconds=timeout_seconds)
        with self._cond:
            if self._closed:
                return
            self._closed = True
        try:
            self._queue.put(None, timeout=0.5)
        except queue.Full:
            pass
        if self._worker.is_alive():
            self._worker.join(timeout=max(0.2, timeout_seconds))
        if self._owns_transport and isinstance(self._transport, _HttpxSiemTransport):
            try:
                self._transport.close()
            except Exception:
                pass
