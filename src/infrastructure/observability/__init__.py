"""Privacy-preserving observability, scrubbing, metrics, and security audit adapters."""

from infrastructure.observability.composite import (
    CompositeTelemetryAdapter,
    build_telemetry_adapter,
)
from infrastructure.observability.llm_tracing import (
    ScrubbingLLMCallbackHandler,
    build_llm_callbacks,
)
from infrastructure.observability.metrics import (
    EXTENDED_SECURITY_COUNTERS,
    TRACKED_SECURITY_COUNTERS,
    SecurityMetricsRegistry,
)
from infrastructure.observability.noop import NoOpSpanHandle, NoOpTelemetryAdapter
from infrastructure.observability.otel import OTelTelemetryAdapter, ScrubbingSpanProcessor
from infrastructure.observability.scrubber import (
    pseudonymize_identifier,
    safe_scrub,
    scrub_mapping,
    scrub_text,
    scrub_value,
)
from infrastructure.observability.security_audit import SecurityAuditEmitter
from infrastructure.observability.sentry import SentryTelemetryAdapter

__all__ = [
    "CompositeTelemetryAdapter",
    "EXTENDED_SECURITY_COUNTERS",
    "NoOpSpanHandle",
    "NoOpTelemetryAdapter",
    "OTelTelemetryAdapter",
    "ScrubbingLLMCallbackHandler",
    "ScrubbingSpanProcessor",
    "SecurityAuditEmitter",
    "SecurityMetricsRegistry",
    "SentryTelemetryAdapter",
    "TRACKED_SECURITY_COUNTERS",
    "build_llm_callbacks",
    "build_telemetry_adapter",
    "pseudonymize_identifier",
    "safe_scrub",
    "scrub_mapping",
    "scrub_text",
    "scrub_value",
]
