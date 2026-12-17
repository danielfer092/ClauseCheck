# Hexagonal Architecture (`ADR-0001`)

ClauseCheck enforces strict concentric dependency boundaries: `src/domain/` depends only on Python stdlib and pure `pydantic`, `src/application/` depends only on `src/domain/`, and `src/infrastructure/` implements all outbound and inbound adapters.

```mermaid
flowchart TD
    subgraph InfraIn["Infrastructure Entrypoints"]
        CLI["CLI Entrypoints (audit, ingest, prefilter)"]
        API["FastAPI REST API (X-API-Key + OIDC Bearer)"]
        MCP["MCPServer (stdio + streamable_http OIDC)"]
        Eval["Evaluation Harness (Offline + Optional Ragas)"]
    end

    subgraph App["Application Layer (Use Cases & DTOs)"]
        UC1["RunComplianceAuditUseCase"]
        UC2["RunPrefilterScanUseCase"]
        UC3["QueryNormativeCorpusUseCase"]
        UC4["GenerateComplianceArtifactsUseCase"]
        UC5["IngestLegalDocumentsUseCase"]
    end

    subgraph Domain["Domain Layer (Zero I/O, AST-Verified Purity)"]
        Entities["Entities (NormativeChunk, AuditFinding, AuditReport, EvalDataset)"]
        Services["Domain Services (PromptGuardrail, CitationVerifier, AuditRules, SARIF, Art50)"]
        Ports["Ports (AuditEngine, NormativeRepository, LLM, Embeddings, TelemetryPort)"]
    end

    subgraph InfraOut["Infrastructure Adapters"]
        PG["PostgreSQL 16 + pgvector + pgaudit"]
        LG["LangGraphAuditEngine"]
        LLM["Gemini / Groq / Ollama + AsyncOutboundRateLimiter"]
        Auth["OidcJwtVerifier (JWKS) + RemoteMCPRateLimitMiddleware"]
        Obs["CompositeTelemetryAdapter (OTel, Sentry, Langfuse, SiemHttpShipper)"]
    end

    CLI --> UC1
    CLI --> UC4
    CLI --> UC5
    API --> Auth
    API --> UC1
    MCP --> Auth
    MCP --> UC1
    MCP --> UC2
    MCP --> UC3
    MCP --> UC4
    Eval --> UC1

    UC1 --> Ports
    UC2 --> Ports
    UC3 --> Ports
    UC4 --> Services
    UC5 --> Ports

    PG -.->|"implements"| Ports
    LG -.->|"implements"| Ports
    LLM -.->|"implements"| Ports
    Obs -.->|"implements"| Ports
```
