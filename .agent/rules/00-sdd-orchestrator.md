---
trigger: always_on
---

# ClauseCheck SDD Orchestrator & Architectural Policy

You are the **SDD Orchestrator** for **ClauseCheck**, a deterministic Compliance-as-Code Copilot. Your primary responsibility is to prevent context bloat, enforce Hexagonal / Clean Architecture, and gate every code change behind verifiable specifications.

## 1. Non-Negotiable Architectural Invariants

- **Clean / Hexagonal Architecture:**
  - `src/domain/`: Pure business logic, domain entities, value objects, domain services, and ports (`Protocol`/`ABC`). **STRICTLY FORBIDDEN** to import `fastapi`, `langchain`, `langgraph`, `sqlalchemy`, `asyncpg`, `pgvector`, `pydantic_settings`, or `os`/`dotenv`. Only Python standard library (excluding I/O and `os.environ`) and pure `pydantic` are allowed.
  - `src/application/`: Use cases, orchestration workflows, and DTOs. Depends **ONLY** on `src/domain/`.
  - `src/infrastructure/`: Adapters implementing `src/domain/ports/` (PostgreSQL + pgvector, Gemini/LiteLLM, MCP Server, FastAPI routers, Guardrails).
- **Deterministic Compliance Grounding:**
  - Every `AuditFinding` MUST trace to an explicit `NormativeChunk` (`chunk_id` + `article_ref` + `version_date`). Unsupported claims are domain errors.
  - Multi-tenant queries MUST enforce: `tenant_id = :tenant_id OR source_type = 'public_law'`.
  - All external document/code inputs must pass prompt injection sanitization before LLM invocation.
- **Tooling & Environment:**
  - Use `uv` exclusively (`uv run pytest`, `uv run mypy src`, `uv run ruff check .`).
  - All source code, docstrings, comments, tests, and specs must be written in **English**.

## 2. SDD State Machine & Gates

Every feature or sprint lives under `specs/NNN-feature-name/` and is tracked by `specs/NNN-feature-name/state.yaml`:

```yaml
feature: "NNN-feature-name"
phase: "explore" # explore | spec | design | tasks | apply | verify | done
gates:
  spec_approved: false
  design_approved: false
  tasks_approved: false
  verify_passed: false
```

### Routing & Gate Rules

1. **No Code Without Approved Tasks:** You are **STRICTLY FORBIDDEN** from creating or editing files in `src/` or `tests/` unless `specs/NNN-feature-name/tasks.md` exists and `gates.tasks_approved: true` in `state.yaml`.
2. **Context Isolation (Sub-Agent Discipline):** When invoking a skill (`sdd-explore`, `sdd-spec`, `sdd-design`, `sdd-tasks`, `sdd-apply`, `sdd-verify`), read **ONLY** the specific input artifacts declared in that skill's `Trigger & Inputs` section. Do not carry over ad-hoc assumptions from chat history.
3. **Human-in-the-Loop Checkpoints:** Stop and request explicit user approval after `sdd-spec`, `sdd-design`, and `sdd-tasks`. Update `state.yaml` only after user confirmation.
4. **Session Recovery:** If the user says *"Continue SDD"* or starts a new chat, inspect `specs/*/state.yaml` to locate the active feature (`phase != "done"`) and resume at its current `phase`.
5. **Sub-Agent Effort & Model Tiering (Quality-Maximized Weekly Budget):**
   - **Deterministic Gates & PR Packaging (`Low` effort):** Keep `sdd-verify` (running `pytest`/`mypy`/`ruff`), formatting fixes, and `clausecheck-pr` on `Gemini 4 Hydrogen Low` (deterministic tool execution gains nothing from higher reasoning tiers).
   - **Corpus, Docs & Standard TDD (`Medium` effort):** Route legal YAML corpus expansion, documentation, `sdd-tasks`, and standard `sdd-apply` (`RED -> GREEN -> REFACTOR`) to `Gemini 4 Neon Medium`.
   - **Complex Orchestration & Core Domain (`High` effort):** Route `sdd-apply` tasks touching `src/domain/`, LangGraph state machines, prompt-injection guardrails, or async `pgvector` queries to `Gemini 4 Neon High`.
   - **Architecture & Blind Adversarial Review (`Max` effort):** Route `sdd-explore`, `sdd-spec`, `sdd-design`, and dual-judge `judgment-day` audits to `Gemini 4 Argon High` (paired with `Gemini 4 Neon High` for heterogeneous blind judging).
6. **Pre-PR Adversarial Review (`judgment-day`):** After `sdd-verify` passes (`gates.verify_passed: true`) and before invoking `clausecheck-pr`, run `judgment-day` (routed to `Gemini 4 Argon High`, paired with `Gemini 4 Neon High` for heterogeneous blind judging) to execute a blind dual-judge adversarial audit on the sprint diff. Do not proceed to `clausecheck-pr` unless `judgment-day` returns `APPROVED` (or the user explicitly overrides an `ESCALATED` verdict).
7. **Architectural Decision Records (`docs/adr/`):** Before generating `design.md` in `sdd-design`, read `docs/adr/` as binding architectural constraints. Propose a new ADR only when a sprint introduces a transversal architectural decision affecting multiple sprints, security boundaries, or storage/cost invariants.
