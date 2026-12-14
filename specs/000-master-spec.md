# MASTER CONTEXT & SPEC: ClauseCheck (BIG school Master's Thesis)

## 1. Purpose and Value Proposition
* **Objective:** Develop a **Continuous Regulatory Compliance Auditor and Copilot (Compliance-as-Code)** for software/AI projects, designed under **Clean Architecture** and **Spec-Driven Development**.
* **Key Differentiator:** Rather than acting as a passive chatbot over public PDFs, the system operates across the entire development lifecycle (*Shift-Left* in the IDE via **MCP** + **CI/CD** in **GitHub Actions**). It inspects **actual source code (AST)**, **dependencies, environment variables, and intent context (`README.md` / `ai-manifest.yaml`)**, cross-referencing them through a **Temporal Hybrid RAG** against public regulations (EU AI Act, GDPR, AEPD Guidelines) and private corporate policies, while generating mandatory legal documentation (*Model Cards* and transparency notices) and standard **SARIF** reports.
* **Multi-Tenant Agnostic Architecture:** The core is 100% law-agnostic. It indexes public regulations (`source_type="public_law"`, `tenant_id="global"`) and private policies (`source_type="internal_policy"`, isolated by `tenant_id`) within a single unified engine, resolving normative hierarchies (EU Regulation > National Law > Official Guideline > Internal Policy) and temporal validity at the article/clause level.

## 2. Official Thesis Scope (Production MVP - Budget: €0)
* **IN SCOPE (Core + High-Impact Enhancements):**
  1. **Structural Legal Ingestion with Granular Validity:** Regulatory parser (EU AI Act 2024/1689, GDPR, AEPD Guidelines, and a simulated internal policy) with automated extraction of temporal validity **per article/clause** (`valid_from`, `valid_until`, reflecting the AI Act's staggered enforcement timelines: 6, 12, 24, and 36 months) and cross-references (e.g., Art. 6 -> Annex III).
  2. **Deterministic Pre-Filter + Intent Context (€0 Cost):** Python scanner that analyzes `.py` files (AST), manifests (`pyproject.toml`, `requirements.txt`, `.env.example`), and functional context (`README.md` or optional `ai-manifest.yaml`) to detect high-risk libraries (biometrics, computer vision) or unauthorized external providers (*Shadow AI*), cross-referencing *what the code does* with *what it is used for* before invoking any LLM. If sufficient business context is missing, it flags the finding for human review (`needs_human_review=True`).
  3. **Agentic Engine (LangGraph) + Anti-Hallucination Validation:** Hybrid search (`pgvector` + BM25) with strict multi-tenant isolation (`tenant_id = :tenant_id OR source_type = 'public_law'`), automated SQL cross-reference resolution, hierarchical conflict auditing, structured output validated via Pydantic v2, and **deterministic citation verification** in pure Python (verifying that every cited `violated_clause_ref` belongs to the chunks retrieved in that turn).
  4. **Security Guardrails (OWASP GenAI LLM Top 10):** Sanitization and encapsulation of analyzed code/text using XML delimiters with a **per-request random nonce** (e.g., `<scanned_code_7f3a>`) and neutralization of closing tags in the input to mitigate *Indirect Prompt Injection*.
  5. **MCP Server (*Model Context Protocol*):** Exposure of the compliance engine via `FastMCP` so developers can query regulations and validate decisions directly from their IDE (Cursor, Claude Code, VS Code) prior to committing.
  6. **Legal Documentation Generator & SARIF Export:** Automated Markdown generation of *Model Cards / System Cards* and *Transparency Notices (Art. 50 AI Act)* grounded in actual repository analysis, plus export of findings to the standard **SARIF** format.
  7. **CI/CD Integration & Quality:** GitHub Action that comments on Pull Requests, uploads the **SARIF** report to *GitHub Code Scanning* (annotating the exact line in the PR), and blocks merges upon critical risks; automated evaluation suite using **Ragas** (20 test cases / edge-case trap questions).

## 3. Future Work and Scalability (Phase 2 - Post-Thesis)
*(Documented in the thesis report as product evolution, outside the initial implementation scope)*
* **Auto-Remediation PRs (Executable `git diff`):** Automated generation of syntactically validated code patches (`ast.parse`) ready to apply via GitHub Suggestions (e.g., automated insertion of PII masking with Presidio).
* **Decision Memory (*Compliance Baseline* / Exceptions):** Signing mechanism for exceptions approved by the legal team tied to the AST block hash (`.compliance-ignore.json` / Postgres table) to prevent alert fatigue on recurring PRs.
* **Multi-Language Support:** Extension of the AST adapter to TypeScript/JavaScript and Java.

## 4. Architecture and Strict Coding Rules (For AI Agents)
* **Pattern:** Clean Architecture / Hexagonal (`src/domain`, `src/application`, `src/infrastructure`).
* **Dependency Rule:** `domain/` MUST NOT import anything from `fastapi`, `langchain`, `sqlalchemy`, or `pydantic_settings`. Only standard Python and pure `pydantic` are permitted.
* **Core Data Contracts:**
  * `NormativeChunk`: `(id, tenant_id: str, source_type: "public_law"|"internal_policy", hierarchy_level: int (1..4), norm_name, article_ref, valid_from: date, valid_until: date|None, cross_references: list[str], content: str, embedding: vector(768))` — *Public laws use `tenant_id="global"`, and all queries must enforce `(tenant_id = :tenant_id OR source_type = 'public_law')`.*
  * `AuditFinding`: `(risk_level: "UNACCEPTABLE"|"HIGH"|"LIMITED"|"MINIMAL", source_file: str, line_number: int|None, evidence: str, violated_clause_ref: str, explanation: str, required_artifact: str|None, needs_human_review: bool, citation_verified: bool)`
* **Conventions:** Python 3.11+, strict typing (`mypy`), `async/await` for I/O, linting with `ruff`, unit tests with `pytest`.

## 5. Tech Stack (€0 Development / ~€18–45/month Production)
* **API & MCP:** FastAPI + Pydantic v2 + `mcp` (`FastMCP`).
* **AI Orchestration:** LangChain + LangGraph (use LCEL and `StateGraph`; deprecated `LLMChain` is forbidden).
* **LLM / Embeddings Adapters:** `LLMProvider` interface compatible with **Google AI Studio (Gemini Free Tier)** / **Groq** and **Ollama** (local). Embedding dimension fixed at `768` (`text-embedding-004` / `nomic-embed-text`) to maintain a single SQL schema *(note: since vector spaces differ, switching embedding models requires re-indexing chunks)*.
* **Persistence:** PostgreSQL 16 + `pgvector` (local Docker / Supabase-Neon Free Tier).
* **Observability, Security & Quality:** OpenTelemetry, hardened Sentry, self-hosted Langfuse / scrubbed LangSmith, unsampled security audit trail (`ADR-0006`), Ragas, random-nonce XML delimiters against *Indirect Prompt Injection*, deterministic citation validation, and SARIF export.

## 6. 6-Sprint Roadmap
* **Sprint 1 (Completed) — Foundations & Domain:** Repository setup, `SPEC.md` / `AGENTS.md`, `docker-compose.yml` (PostgreSQL 16 + `pgvector`), hexagonal structure, domain entities (`NormativeChunk`, `AuditFinding`), and initial SQL schema.
* **Sprint 2 (Completed) — Legal Ingestion & Deterministic Pre-Filter:** Structural ingestion pipeline (AI Act with staggered validity per article, GDPR, AEPD Guidelines, and internal policy) + deterministic Python scanner (AST + manifests/dependencies + `README.md` / `ai-manifest.yaml`).
* **Sprint 3 (Completed) — Agentic Engine & Core Guardrails:** LangGraph workflow (Temporal Router + Hybrid Search with `tenant_id` filter + Cross-reference fetcher + Hierarchical Auditor), OWASP guardrails (nonce XML delimiter + sanitization), deterministic citation validator, and `POST /api/v1/audit` endpoint.
* **Sprint 4 — Privacy-Preserving Observability & Security Audit Trail (`ADR-0006`):** `TelemetryPort` hexagonal port, 3-mode `.env` factory, fail-closed `scrubber.py`, unsampled `security_audit.py` JSON audit records, OpenTelemetry traces & low-cardinality metrics, hardened Sentry, and dual-mode Langfuse / scrubbed LangSmith tracing.
* **Sprint 5 — Shift-Left Integration & Artifacts:** `FastMCP` server for IDEs, *Model Cards* and transparency notice (Art. 50) generator, **SARIF** exporter, and GitHub Action (PR comments, *Code Scanning* upload, and blocking on critical risk).
* **Sprint 6 — Cloud Deployment, Auth, LLMOps Evaluation & Hardening:** **Ragas** evaluation suite (20 test cases / temporal, hierarchical, and *prompt injection* trap questions), off-host SIEM/WORM shipping, PostgreSQL `pgaudit`, self-hosted Langfuse `docker-compose` profile, auth & cloud deployment hardening, and Mermaid diagrams.