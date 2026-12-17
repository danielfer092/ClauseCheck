# Privacy-Preserving Observability, SIEM/WORM & PostgreSQL `pgaudit` (`ADR-0006`, `ADR-0008`)

All telemetry passes through a fail-closed privacy scrubber and dedicated HMAC tenant/IP pseudonymizer before leaving the process to OpenTelemetry, Sentry, self-hosted Langfuse, or off-host SIEM/WORM sinks, complemented by PostgreSQL `pgaudit` DDL/role logging.

```mermaid
flowchart TD
    Events["Audit Pipeline & Security Events"] --> Port["TelemetryPort (Pure Domain Port)"]
    Port --> Composite["CompositeTelemetryAdapter (.env 3-Mode Factory)"]

    Composite --> Scrubber["Fail-Closed Scrubber + HMAC Pseudonymizer"]
    Scrubber -->|"Scrubber Error"| Drop["Drop Payload & Increment telemetry_scrubber_dropped_total"]
    Scrubber -->|"Mode 0 / Always Active"| LocalAudit["SecurityAuditEmitter (stderr/logs, P1/P2/P3/NONE)"]
    Scrubber -->|"SIEM_WEBHOOK_URL (HTTPS in prod)"| SIEM["SiemHttpShipper (Bounded Queue + Backoff, Fail-Open)"]
    Scrubber -->|"OTEL_EXPORTER_OTLP_ENDPOINT"| OTel["OTel Collector -> Tempo / Prometheus / Loki"]
    Scrubber -->|"SENTRY_DSN (send_default_pii=False)"| Sentry["Hardened Sentry APM"]
    Scrubber -->|"--profile langfuse (127.0.0.1)"| Langfuse["Self-Hosted Langfuse Tracing"]

    DB["PostgreSQL 16 + pgvector"] --> PGAudit["pgaudit (ddl,role,write; log_parameter=off) + Least-Privilege Roles"]
```
