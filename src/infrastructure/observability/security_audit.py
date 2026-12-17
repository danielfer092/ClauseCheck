"""Unsampled immutable JSON security & administrative audit trail emitter (ADR-0006)."""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path, PurePosixPath
from typing import Final, Literal, TextIO

from domain.exceptions import ObservabilityConfigError
from domain.ports.telemetry import ScrubberChannel, SecurityAuditEvent
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.scrubber import safe_scrub, scrub_mapping
from infrastructure.observability.siem import SiemHttpShipper

_AUDIT_LOGGER_NAME: Final[str] = "clausecheck.security.audit"
_MAX_FILE_BYTES: Final[int] = 10 * 1024 * 1024
_BACKUP_COUNT: Final[int] = 5


def _validate_logs_relative_path(raw_path: str, workspace_root: Path) -> Path:
    normalized = raw_path.strip().replace("\\", "/")
    if (
        not normalized
        or normalized.startswith("/")
        or (len(normalized) >= 2 and normalized[1] == ":")
    ):
        raise ObservabilityConfigError(
            "security_audit_log_file must be a relative path inside logs/."
        )
    posix = PurePosixPath(normalized)
    if ".." in posix.parts or not posix.parts or posix.parts[0] != "logs" or len(posix.parts) < 2:
        raise ObservabilityConfigError(
            "security_audit_log_file must stay strictly inside logs/ without traversal."
        )
    resolved_logs_root = (workspace_root / "logs").resolve()
    resolved_target = (workspace_root / Path(*posix.parts)).resolve()
    try:
        resolved_target.relative_to(resolved_logs_root)
    except ValueError as exc:
        raise ObservabilityConfigError(
            "security_audit_log_file escaped the workspace logs/ directory."
        ) from exc
    return resolved_target


class SecurityAuditEmitter:
    """Unsampled JSON emitter for administrative mutations and intrusion signals."""

    def __init__(
        self,
        *,
        stream_name: Literal["stderr", "stdout"] = "stderr",
        stream: TextIO | None = None,
        log_file_path: str | None = None,
        workspace_root: Path | None = None,
        metrics: SecurityMetricsRegistry | None = None,
        on_scrubber_drop: Callable[[ScrubberChannel], None] | None = None,
        siem_shipper: SiemHttpShipper | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._stream_name = stream_name
        self._explicit_stream = stream
        self._metrics = metrics
        self._on_scrubber_drop = on_scrubber_drop
        self._siem_shipper = siem_shipper
        self._file_handler: RotatingFileHandler | None = None

        if log_file_path is not None and log_file_path.strip():
            root = (workspace_root or Path.cwd()).resolve()
            target_file = _validate_logs_relative_path(log_file_path, root)
            target_file.parent.mkdir(parents=True, exist_ok=True)
            self._file_handler = RotatingFileHandler(
                target_file,
                maxBytes=_MAX_FILE_BYTES,
                backupCount=_BACKUP_COUNT,
                encoding="utf-8",
            )

    def _target_stream(self) -> TextIO:
        if self._explicit_stream is not None:
            return self._explicit_stream
        return sys.stderr if self._stream_name == "stderr" else sys.stdout

    def _record_drop(self, channel: ScrubberChannel) -> None:
        if self._metrics is not None:
            self._metrics.increment("telemetry_scrubber_dropped_total")
        if self._on_scrubber_drop is not None:
            self._on_scrubber_drop(channel)

    def emit(self, event: SecurityAuditEvent) -> None:
        """Scrub fail-closed and write single-line JSON audit record fail-open."""
        raw_payload = event.model_dump(mode="json")
        raw_payload["logger"] = _AUDIT_LOGGER_NAME
        ok, scrubbed = safe_scrub(
            scrub_mapping,
            raw_payload,
            channel="siem",
            on_drop=self._record_drop,
        )
        if not ok or not isinstance(scrubbed, dict):
            return

        try:
            line = json.dumps(scrubbed, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            self._record_drop("siem")
            return

        with self._lock:
            try:
                stream = self._target_stream()
                stream.write(line + "\n")
                stream.flush()
            except Exception:
                # Fail-open for availability if local stderr/stdout stream is unavailable.
                pass

            if self._file_handler is not None:
                try:
                    import logging

                    record = logging.LogRecord(
                        name=_AUDIT_LOGGER_NAME,
                        level=logging.INFO,
                        pathname="",
                        lineno=0,
                        msg=line,
                        args=(),
                        exc_info=None,
                    )
                    self._file_handler.emit(record)
                except Exception:
                    pass

        if self._siem_shipper is not None:
            try:
                self._siem_shipper.enqueue(scrubbed)
            except Exception:
                pass

    def flush(self, timeout_seconds: float = 2.0) -> None:
        """Flush buffered off-host SIEM records fail-open."""
        if self._siem_shipper is not None:
            try:
                self._siem_shipper.flush(timeout_seconds=timeout_seconds)
            except Exception:
                pass

    def close(self) -> None:
        """Close optional rotating file handler and SIEM shipper cleanly."""
        if self._siem_shipper is not None:
            try:
                self._siem_shipper.close()
            except Exception:
                pass
        with self._lock:
            if self._file_handler is not None:
                try:
                    self._file_handler.close()
                except Exception:
                    pass
                self._file_handler = None
