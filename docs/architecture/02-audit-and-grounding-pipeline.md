# Compliance Audit & Fail-Closed Grounding Pipeline (`ADR-0004`, `ADR-0005`)

Every audit passes through a zero-cost deterministic AST/manifest pre-filter before any embedding or LLM invocation, followed by bi-temporal multi-tenant RAG, random-nonce XML guardrails, and fail-closed citation verification.

```mermaid
flowchart LR
    Repo["Repository Snapshot or Inline Payload"] --> Pre["AST & Manifest Pre-Filter (EUR 0)"]
    Pre -->|"Clean & no force_llm_audit"| Short["Short-Circuit MINIMAL (EUR 0)"]
    Pre -->|"AI / PII / Shadow AI Signals"| RAG["Bi-Temporal Hybrid RRF (tenant_id OR public_law)"]
    RAG --> XRef["Cross-Reference Resolution (Art. 6 -> Annex III)"]
    XRef --> Guard["PromptGuardrail (>=128-bit Random Nonce XML)"]
    Guard --> Limiter["AsyncOutboundRateLimiter (RPM Bucket + Jitter Backoff)"]
    Limiter --> LLM["Structured ComplianceAuditorLLM (AuditLLMOutput)"]
    LLM --> Verify["Deterministic verify_candidate_findings()"]
    Verify -->|"Ungrounded & retries remain"| LLM
    Verify -->|"Verified / Quarantined"| Report["AuditReport (Immutable needs_human_review)"]
    Report --> Export["Pure Exports (SARIF v2.1.0, Model Card, Art. 50 Notice)"]
```
