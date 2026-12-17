# Architectural Decision Records (ADRs)

This directory documents transversal architectural decisions for **ClauseCheck** using a lightweight MADR format. Feature-level designs live in `specs/NNN-feature-name/design.md`.

| ADR | Title | Status | Scope |
| :--- | :--- | :--- | :--- |
| [0001](0001-hexagonal-architecture-and-domain-purity.md) | Hexagonal Architecture and AST-Enforced Domain Purity | Accepted | All Sprints |
| [0002](0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md) | PostgreSQL + pgvector Hybrid RRF with CTE Tenant & Temporal Filtering | Accepted | Sprint 1+ |
| [0003](0003-fixed-768-embedding-dimensionality-and-canonical-refs.md) | Fixed 768-Dimensional Embeddings and Canonical Article References | Accepted | Sprint 1–2 |
| [0004](0004-zero-cost-ast-prefilter-before-llm-invocation.md) | Zero-Cost Deterministic AST Pre-Filter Before LLM Invocation | Accepted (Amended by ADR-0009) | Sprint 2–3, 7 |
| [0005](0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md) | Random-Nonce XML Guardrails and Fail-Closed Citation Grounding | Accepted | Sprint 3–6 |
| [0006](0006-privacy-preserving-observability.md) | Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting | Accepted | Sprint 4–6 |
| [0007](0007-mcp-dual-transport-and-compliance-artifact-export.md) | MCP Dual-Transport Trust Boundary and Deterministic Compliance Artifact Export | Accepted | Sprint 5–6 |
| [0008](0008-cloud-auth-siem-and-llmops-evaluation.md) | Cloud OAuth2/OIDC Identity Binding, Off-Host SIEM/WORM Shipping, and LLMOps Evaluation Isolation | Accepted | Sprint 6 |
| [0009](0009-fail-closed-prefilter-coverage-and-excerpt-isolation.md) | Fail-Closed Pre-Filter Coverage Escalation and Isolated Excerpt Extraction | Accepted | Sprint 7+ |

Related security documentation: [`docs/security/threat-model.md`](../security/threat-model.md).
