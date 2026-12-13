# Technical Design: LangGraph Audit Engine & OWASP Guardrails (`003-langgraph-audit-engine`)

## Binding Architectural Constraints
This design conforms strictly to:
- `specs/003-langgraph-audit-engine/spec.md` (`[REQ-01]`–`[REQ-15]`)
- `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal boundaries & AST-enforced domain purity — zero framework/I/O imports in `src/domain/`, and `src/application/` depends exclusively on `src/domain/`)
- `docs/adr/0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md` (PostgreSQL + `pgvector` CTE tenant/temporal filtering & exact cross-reference resolution)
- `docs/adr/0003-fixed-768-embedding-dimensionality-and-canonical-refs.md` (Fixed 768-dim embeddings & pure domain canonicalization of `article_ref`/`cross_references`)
- `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-cost static AST pre-filter short-circuiting, immutable `needs_human_review`, and `untrusted_context` trust boundary)

> **Authorized ADR & Threat Model (`ADR-0005`):** Sprint 3 establishes a transversal security boundary shared across Sprint 3 (LangGraph + HTTP API), Sprint 4 (`FastMCP` IDE tool + Model Card/Transparency generators), and Sprint 5 (`Ragas` prompt-injection & citation evaluation): **per-request cryptographic random-nonce XML delimiters (`PromptGuardrail`) paired with fail-closed deterministic citation grounding**. During `sdd-apply`, `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` will be authored, indexed in `docs/adr/0000-index.md`, and cross-linked with `docs/security/threat-model.md`.

---

## 1. Architecture Layer Mapping

### Modified Files (Sprint 3 Implementation)
| Layer / Area | Path | Responsibility / Change |
| :--- | :--- | :--- |
| Config / Deps | `pyproject.toml` | Add `bandit>=1.8.0` and `pip-audit>=2.7.0` to `dev` optional dependencies for local & CI security verification gates. |
| Local Infra | `docker-compose.yml` | Bind PostgreSQL port strictly to loopback (`127.0.0.1:5432:5432`) instead of `0.0.0.0`. |
| CI / DevSecOps | `.github/workflows/ci.yml` | Run `pip-audit --strict --skip-editable` against locked dependencies, `bandit -c pyproject.toml -r src -ll`, Docker image build, and Trivy container vulnerability scan (failing on `HIGH`/`CRITICAL`). |
| Persistence DDL | `scripts/init-db.sql` | Add idempotent partial index `idx_normative_chunks_public_article_temporal` (`WHERE source_type = 'public_law'`) and idempotent least-privilege PostgreSQL roles (`clausecheck_ingest` vs `clausecheck_audit_ro`) without hardcoded passwords. |
| Domain | `src/domain/exceptions.py` | Add `LLMProviderError`, `AuditEngineError`, and `PromptGuardrailError` inheriting from `DomainError`. |
| Domain Port | `src/domain/ports/normative_repository.py` | Add `find_public_law_by_article_refs(article_refs, as_of_date)` to resolve cross-norm references across active `public_law` documents without tenant leakage. |
| Domain Port | `src/domain/ports/repository_scanner.py` | Add `InlineArtifactScanner` protocol (`scan_inline(payload: InlineRepositoryPayload) -> RepositoryScanSnapshot`) for zero-disk HTTP static inspection. |
| Domain Exports | `src/domain/entities/__init__.py` | Re-export `validate_tenant_id`, `TENANT_ID_PATTERN`, and Sprint 3 audit entities (`GroundingStatus`, `InlineFileArtifact`, `InlineRepositoryPayload`, `CandidateFinding`, `AuditLLMOutput`, `GuardrailedPromptPayload`, `RetrievedChunkProvenance`, `CitationVerificationOutcome`, `AuditReport`). |
| Domain Exports | `src/domain/ports/__init__.py` | Re-export `InlineArtifactScanner`, `ComplianceAuditorLLM`, and `AuditEngine`. |
| Domain Exports | `src/domain/services/__init__.py` | Re-export `generate_crypto_nonce`, `sanitize_untrusted_text`, `build_guardrailed_payload`, `build_retrieval_queries`, `validate_chunk_scope`, `verify_candidate_findings`, and `compute_overall_risk_level`. |
| Config | `src/infrastructure/config.py` | Add `LLMSettings` (`ollama_base_url` `http`/`https` validator, granular timeouts, `SecretStr` keys), `AuditEngineSettings`, and `SecuritySettings` (`environment="production"` default, `api_keys_json: SecretStr`, rate-limit settings). |
| Persistence | `src/infrastructure/persistence/postgres/normative_repository.py` | Enforce `validate_tenant_id()` (`^[a-zA-Z0-9_-]{1,64}$`) and implement `find_public_law_by_article_refs()` enforcing `source_type = 'public_law'`, `valid_from <= as_of_date`, and `(valid_until IS NULL OR valid_until >= as_of_date)`. |
| Scanner | `src/infrastructure/scanners/python_repository_scanner.py` | Extract shared `_inspect_python_source()` capturing `(SyntaxError, ValueError, RecursionError, MemoryError)` against AST DoS, and implement `InMemoryArtifactScanner` (zero disk I/O, `.env` exclusion). |
| LLM Factory | `src/infrastructure/llm/factory.py` | Add `create_auditor_llm(settings: LLMSettings) -> ComplianceAuditorLLM`. |
| Env Template | `.env.example` | Document optional Sprint 3 environment, LLM, API-key, and rate-limit settings without real secrets. |
| Docs Index | `docs/adr/0000-index.md` | Register `ADR-0005` (`Random-Nonce XML Guardrails and Fail-Closed Citation Grounding`). |
| Tests | `tests/unit/test_domain_purity.py` | Extend AST purity tests to verify `src/application/` imports ONLY stdlib, `pydantic`, `domain`, and `application` (zero `infrastructure`, `fastapi`, `langgraph`, `langchain`, `sqlalchemy`, `httpx`, `yaml`, or `tenacity`). |
| Tests | `tests/unit/test_normative_repository_port.py` | Extend Protocol signature checks for `find_public_law_by_article_refs`. |
| Tests | `tests/unit/test_repository_input_validation.py` | Extend input-guard and allowlist tests for `find_public_law_by_article_refs` and strict `tenant_id` regex validation. |

### New Files (Sprint 3 Implementation)
| Layer / Area | Path | Responsibility |
| :--- | :--- | :--- |
| Domain Entities | `src/domain/entities/audit.py` | Pure `TENANT_ID_PATTERN` / `validate_tenant_id()` (`^[a-zA-Z0-9_-]{1,64}$`) and immutable Pydantic v2 contracts (`GroundingStatus`, `InlineFileArtifact`, `InlineRepositoryPayload`, `CandidateFinding`, `AuditLLMOutput`, `GuardrailedPromptPayload`, `RetrievedChunkProvenance`, `CitationVerificationOutcome`, `AuditReport`). |
| Domain Service | `src/domain/services/prompt_guardrail.py` | Pure OWASP LLM01 guardrail (`secrets`, `re` only): cryptographic nonce generation, tag-breakout & control-char neutralization, deterministic truncation, and XML nonce wrapping. |
| Domain Service | `src/domain/services/audit_rules.py` | Pure deterministic audit logic: query derivation from trusted signals, defense-in-depth tenant/temporal chunk validation, batch `verify_finding_citation` verification, and overall risk aggregation. |
| Domain Port | `src/domain/ports/compliance_auditor_llm.py` | Async `ComplianceAuditorLLM` protocol returning structured `AuditLLMOutput`. |
| Domain Port | `src/domain/ports/audit_engine.py` | Async `AuditEngine` protocol decoupling `src/application/` from LangGraph `StateGraph`. |
| Application DTOs | `src/application/dtos/audit.py` | `RunComplianceAuditRequest` DTO enforcing `validate_tenant_id()` and single input source. |
| Application | `src/application/use_cases/run_compliance_audit.py` | `RunComplianceAuditUseCase` orchestrating pre-filter acquisition -> zero-cost short-circuit -> `AuditEngine.run_audit()`. |
| Infrastructure | `src/infrastructure/logging.py` | Structured JSON log formatter + `LogRedactionFilter` redacting API keys, auth headers, and credentialed database URIs. |
| Infrastructure | `src/infrastructure/observability/__init__.py` | Security observability package exports. |
| Infrastructure | `src/infrastructure/observability/metrics.py` | Thread/async-safe in-memory `SecurityMetricsRegistry` tracking audit, auth, rate-limit, guardrail, and citation counters. |
| Infrastructure | `src/infrastructure/llm/prompts.py` | System prompt & retry-feedback builders (OWASP passive-data framing, `HierarchyLevel` conflict rules, closed-world citation allowlist). |
| Infrastructure | `src/infrastructure/llm/gemini_auditor.py` | `GeminiComplianceAuditorLLM` using LCEL `ChatGoogleGenerativeAI.with_structured_output(AuditLLMOutput)` + `tenacity` retries (no `LLMChain`). |
| Infrastructure | `src/infrastructure/llm/ollama_auditor.py` | `OllamaComplianceAuditorLLM` using `httpx.AsyncClient` `/api/chat` with JSON Schema structured output, granular timeouts, and `tenacity` retries. |
| Infrastructure | `src/infrastructure/llm/groq_auditor.py` | `GroqComplianceAuditorLLM` using `httpx.AsyncClient` OpenAI-compatible structured JSON output, granular timeouts, and `tenacity` retries. |
| Infrastructure | `src/infrastructure/audit/__init__.py` | Audit engine package exports. |
| Infrastructure | `src/infrastructure/audit/graph.py` | `LangGraphAuditEngine` (`StateGraph` implementing `AuditEngine`): temporal routing, hybrid search, two-pass cross-ref resolution, OWASP guardrail node, LLM auditor node, citation verification retry loop, security counter emission, and fail-closed finalizer. |
| Infrastructure API | `src/infrastructure/entrypoints/api/schemas.py` | Strict Pydantic v2 HTTP request/response schemas (`HealthResponse`, `AuditHttpRequest`, `ErrorResponse`). |
| Infrastructure API | `src/infrastructure/entrypoints/api/security.py` | `ApiKeyAuthenticator` (`hmac.compare_digest`), `InMemoryRateLimiter` (IP + tenant sliding window), and `SecurityHeadersMiddleware`. |
| Infrastructure API | `src/infrastructure/entrypoints/api/app.py` | FastAPI `create_app()` (`ENVIRONMENT="production"` disables `/docs`/`/redoc`/`/openapi.json`), exposing `GET /health` and `POST /api/v1/audit` with auth, rate limiting, payload bounds, error mapping, and lifespan DB disposal. |
| Infrastructure CLI | `src/infrastructure/entrypoints/cli/audit.py` | Thin `clausecheck-audit` CLI entrypoint for local repository compliance auditing. |
| Container | `Dockerfile` & `.dockerignore` | Multi-stage non-root hardened container image and strict build-context exclusion file. |
| Security Docs | `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` | Transversal ADR for random-nonce XML guardrails and fail-closed citation grounding. |
| Security Docs | `docs/security/threat-model.md` | Microsoft SDL STRIDE + OWASP LLM/API threat model linked to `ADR-0005`. |

---

## 2. Domain Models, Value Objects & Pure Services

### 2.1 Domain Exceptions (`src/domain/exceptions.py`)
```python
class LLMProviderError(DomainError):
    """Raised when auditor LLM configuration is invalid or upstream inference fails."""


class AuditEngineError(DomainError):
    """Raised when audit orchestration preconditions or graph invariants are violated."""


class PromptGuardrailError(DomainError):
    """Raised when prompt-injection encapsulation or nonce invariants are violated."""
```

### 2.2 Audit Entities & Contracts (`src/domain/entities/audit.py`)
Pure `pydantic` + stdlib (`datetime`, `enum`, `pathlib.PurePosixPath` or pure string POSIX validation without filesystem I/O, `uuid`) — **NOTE:** because `pathlib` is listed in `FORBIDDEN_DOMAIN_IMPORTS` in `tests/unit/test_domain_purity.py`, path normalization in `src/domain/entities/audit.py` MUST use pure string operations (`re` / string splitting), **NOT** `pathlib`.

```python
TENANT_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def validate_tenant_id(value: object) -> str:
    """Validate trimmed tenant_id against strict zero-trust allowlist ^[a-zA-Z0-9_-]{1,64}$."""
    if not isinstance(value, str):
        raise TenantIsolationViolationError("tenant_id must be a string.")
    cleaned = value.strip()
    if not TENANT_ID_PATTERN.fullmatch(cleaned):
        raise TenantIsolationViolationError(
            "tenant_id must match ^[a-zA-Z0-9_-]{1,64}$ after trimming."
        )
    return cleaned


class GroundingStatus(StrEnum):
    """Deterministic citation verification outcome for an AuditReport."""

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SHORT_CIRCUITED = "SHORT_CIRCUITED"


class InlineFileArtifact(BaseModel):
    """Bounded in-memory repository file supplied via API or test callers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    content: str

    @field_validator("path", mode="before")
    @classmethod
    def _validate_relative_posix_path(cls, value: object) -> str:
        # Reject non-strings, NUL bytes, backslashes/segments escaping root ('..'),
        # leading '/' or Windows drive prefixes ('C:'), and real .env files
        # (.env or .env.* other than .env.example / .env.template / .env.sample).
        ...


class InlineRepositoryPayload(BaseModel):
    """In-memory repository snapshot payload for HTTP audits (zero host disk access)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_name: str = "inline-repository"
    files: list[InlineFileArtifact] = Field(min_length=1)


class CandidateFinding(BaseModel):
    """Structured finding candidate emitted by an LLM before deterministic verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    risk_level: RiskLevel
    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    evidence: str
    violated_clause_ref: str
    chunk_id: UUID
    version_date: date
    explanation: str
    required_artifact: str | None = None
    hierarchy_conflict_note: str | None = None


class AuditLLMOutput(BaseModel):
    """Top-level structured Pydantic v2 output contract from ComplianceAuditorLLM."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    findings: list[CandidateFinding] = Field(default_factory=list)
    analysis_summary: str | None = None


class GuardrailedPromptPayload(BaseModel):
    """Nonce-delimited untrusted payload produced by PromptGuardrail."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    nonce: str
    wrapped_untrusted_context: str
    wrapped_scanned_code: str
    truncated_fields: list[str] = Field(default_factory=list)
    neutralized_breakout_count: int = Field(default=0, ge=0)


class RetrievedChunkProvenance(BaseModel):
    """Traceability metadata for normative chunks retrieved during an audit run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: UUID
    norm_name: str
    article_ref: str
    valid_from: date
    hierarchy_level: HierarchyLevel
    source_type: SourceType
    via_cross_reference: bool = False


class CitationVerificationOutcome(BaseModel):
    """Result of verifying LLM candidate findings against active retrieved chunks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verified_findings: list[AuditFinding] = Field(default_factory=list)
    rejected_reasons: list[str] = Field(default_factory=list)
    rejected_count: int = Field(default=0, ge=0)


class AuditReport(BaseModel):
    """Final immutable, fail-closed compliance audit report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: date
    repository_name: str
    short_circuited: bool
    overall_risk_level: RiskLevel
    grounding_status: GroundingStatus
    findings: list[AuditFinding] = Field(default_factory=list)
    needs_human_review: bool
    escalation_reasons: list[str] = Field(default_factory=list)
    rejected_findings_count: int = Field(default=0, ge=0)
    verification_warnings: list[str] = Field(default_factory=list)
    unresolved_cross_references: list[str] = Field(default_factory=list)
    retrieved_chunks_count: int = Field(default=0, ge=0)
    retrieved_provenance: list[RetrievedChunkProvenance] = Field(default_factory=list)
    citation_retry_attempts: int = Field(default=0, ge=0)
    prefilter_assessment: PrefilterAssessment

    @model_validator(mode="after")
    def _enforce_fail_closed_citations(self) -> AuditReport:
        for finding in self.findings:
            if not finding.citation_verified:
                raise UnverifiedCitationError(
                    "AuditReport.findings cannot contain unverified findings."
                )
        return self
```

### 2.3 OWASP LLM01 Prompt Guardrail Service (`src/domain/services/prompt_guardrail.py`)
Pure Python (`re`, `secrets`) — zero forbidden imports:
```python
def generate_crypto_nonce(byte_length: int = 16) -> str:
    """Return a cryptographic random hex nonce (>= 16 bytes / 128 bits)."""
    if byte_length < 16:
        raise PromptGuardrailError("Guardrail nonce requires at least 16 bytes (128 bits).")
    return secrets.token_hex(byte_length)


def sanitize_untrusted_text(
    raw_text: str,
    *,
    nonce: str,
    max_chars: int,
) -> tuple[str, int, bool]:
    """Strip unsafe control chars, neutralize XML breakout tags, and enforce char bounds.

    Returns (sanitized_text, neutralized_count, was_truncated).
    """
    ...


def build_guardrailed_payload(
    untrusted_context: UntrustedContext,
    *,
    code_excerpts: Sequence[tuple[str, str]] = (),
    nonce: str | None = None,
    max_untrusted_chars: int = 12_000,
    max_code_chars: int = 12_000,
) -> GuardrailedPromptPayload:
    """Wrap sanitized untrusted repository text and code excerpts in random-nonce XML tags."""
    ...
```
- **Sanitization & Breakout Rules:**
  1. Validate `nonce` is a non-empty hexadecimal string of length `>= 32` (128 bits); generate via `generate_crypto_nonce()` when `nonce is None`.
  2. Strip `\x00` and ASCII control characters outside `\n`, `\r`, `\t`.
  3. Neutralize any case-insensitive, whitespace-padded XML tags matching `< /? scanned_code ... >`, `< /? untrusted_context ... >`, or literal occurrences of the active `nonce` token inside untrusted text (e.g., replacing `<` / `>` with escaped equivalents `[NEUTRALIZED_TAG: ...]` and redacting echoed nonce strings) so injected payloads can never close `<scanned_code_{nonce}>` or `<untrusted_context_{nonce}>`.
  4. Apply deterministic per-section character truncation and record `truncated_fields` and `neutralized_breakout_count`.

### 2.4 Pure Audit Routing & Verification Rules (`src/domain/services/audit_rules.py`)
Pure Python (`collections.abc`, `datetime`, `re`) — zero I/O:
```python
def build_retrieval_queries(
    assessment: PrefilterAssessment,
    *,
    max_queries: int = 5,
) -> list[str]:
    """Derive deterministic bounded search queries solely from trusted PrefilterSignals & tags."""
    ...


def validate_chunk_scope(
    chunks: Sequence[NormativeChunk],
    *,
    tenant_id: str,
    audit_date: date,
) -> list[NormativeChunk]:
    """Defense-in-depth check rejecting any cross-tenant or temporally inactive chunk."""
    ...


def verify_candidate_findings(
    candidates: Sequence[CandidateFinding],
    retrieved_chunks: Sequence[NormativeChunk],
    *,
    tenant_id: str,
    audit_date: date,
    immutable_human_review: bool,
) -> CitationVerificationOutcome:
    """Verify every CandidateFinding via verify_finding_citation() + scope checks."""
    ...


def compute_overall_risk_level(findings: Sequence[AuditFinding]) -> RiskLevel:
    """Return highest RiskLevel among verified findings, or RiskLevel.MINIMAL if empty."""
    ...
```
- **`validate_chunk_scope` invariants:** Raises `TenantIsolationViolationError` if any chunk has `source_type != PUBLIC_LAW and chunk.tenant_id != tenant_id`, and `TemporalValidityError` if `not chunk.is_active_on(audit_date)`.
- **`verify_candidate_findings` behavior:** Maps each `CandidateFinding` into an unverified `AuditFinding(needs_human_review=immutable_human_review, citation_verified=False, ...)` and calls `verify_finding_citation(finding, scoped_chunks)`. Invalid candidates do NOT abort the batch; each failure appends a descriptive diagnostic string to `rejected_reasons` and increments `rejected_count`.

---

## 3. Ports (Interfaces) & Application Orchestration

### 3.1 Extended `NormativeRepository` Port (`src/domain/ports/normative_repository.py`)
```python
@runtime_checkable
class NormativeRepository(Protocol):
    async def upsert_chunks(self, chunks: Sequence[NormativeChunk]) -> list[UUID]: ...
    async def get_by_id(self, chunk_id: UUID, tenant_id: str) -> NormativeChunk | None: ...
    async def hybrid_search(
        self,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        as_of_date: date,
        limit: int = 10,
    ) -> list[NormativeChunk]: ...
    async def find_by_article_refs(
        self,
        tenant_id: str,
        norm_name: str,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]: ...

    async def find_public_law_by_article_refs(
        self,
        article_refs: Sequence[str],
        as_of_date: date,
    ) -> list[NormativeChunk]:
        """Resolve active public_law chunks matching canonical article_refs across all norms."""
        ...
```

### 3.2 `InlineArtifactScanner` Port (`src/domain/ports/repository_scanner.py`)
```python
@runtime_checkable
class InlineArtifactScanner(Protocol):
    """Asynchronous static scanner for bounded in-memory repository payloads (zero disk I/O)."""

    async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
        """Analyze inline Python AST, manifests, and env templates without filesystem access."""
        ...
```

### 3.3 `ComplianceAuditorLLM` Port (`src/domain/ports/compliance_auditor_llm.py`)
```python
@runtime_checkable
class ComplianceAuditorLLM(Protocol):
    """Asynchronous provider-agnostic LLM interface returning structured candidate findings."""

    async def audit_compliance(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        signals: Sequence[PrefilterSignal],
        candidate_regulatory_tags: Sequence[str],
        retrieved_chunks: Sequence[NormativeChunk],
        guardrailed_payload: GuardrailedPromptPayload,
        correction_feedback: Sequence[str] = (),
    ) -> AuditLLMOutput:
        """Evaluate code signals against active normative chunks and emit candidate findings."""
        ...
```

### 3.4 `AuditEngine` Port (`src/domain/ports/audit_engine.py`)
```python
@runtime_checkable
class AuditEngine(Protocol):
    """Asynchronous compliance audit engine port decoupling application from LangGraph."""

    async def run_audit(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        assessment: PrefilterAssessment,
        code_excerpts: Sequence[tuple[str, str]] = (),
        force_llm_audit: bool = False,
    ) -> AuditReport:
        """Execute full compliance audit workflow and return a verified AuditReport."""
        ...
```

### 3.5 Application DTO & Use Case (`src/application/dtos/audit.py` & `use_cases/run_compliance_audit.py`)
`src/application/` imports **ONLY** from `src/domain/`:
```python
class RunComplianceAuditRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    audit_date: date | None = None
    tenant_approved_providers: list[str] | None = None
    prefilter_assessment: PrefilterAssessment | None = None
    inline_payload: InlineRepositoryPayload | None = None
    repository_path: str | None = None
    force_llm_audit: bool = False

    @model_validator(mode="after")
    def _validate_single_source_and_tenant(self) -> RunComplianceAuditRequest:
        # 1. Strip & require non-empty tenant_id (raise TenantIsolationViolationError).
        # 2. Require exactly one of (prefilter_assessment, inline_payload, repository_path).
        ...
```
```python
class RunComplianceAuditUseCase:
    """Orchestrates pre-filter acquisition, €0 short-circuiting, and AuditEngine execution."""

    def __init__(
        self,
        *,
        audit_engine: AuditEngine,
        local_scanner: RepositoryScanner | None = None,
        inline_scanner: InlineArtifactScanner | None = None,
    ) -> None: ...

    async def execute(self, request: RunComplianceAuditRequest) -> AuditReport:
        # 1. Resolve effective audit_date = request.audit_date or datetime.now(UTC).date().
        # 2. Resolve PrefilterAssessment (direct, via inline_scanner + evaluate_prefilter_snapshot,
        #    or via local_scanner + evaluate_prefilter_snapshot).
        # 3. Extract bounded inline code_excerpts when inline_payload is provided.
        # 4. Delegate to self._audit_engine.run_audit(...).
        ...
```

---

## 4. Infrastructure Contracts (LangGraph, SQL, LLM Adapters, FastAPI & CLI)

### 4.1 LangGraph Stateful Audit Workflow (`src/infrastructure/audit/graph.py`)
`LangGraphAuditEngine` implements `AuditEngine` using `langgraph.graph.StateGraph`:

```python
class AuditGraphState(TypedDict, total=False):
    tenant_id: str
    audit_date: date
    assessment: PrefilterAssessment
    code_excerpts: list[tuple[str, str]]
    force_llm_audit: bool
    queries: list[str]
    retrieved_chunks: list[NormativeChunk]
    xref_chunk_ids: list[UUID]
    unresolved_cross_references: list[str]
    guardrailed_payload: GuardrailedPromptPayload
    candidate_output: AuditLLMOutput | None
    verification_outcome: CitationVerificationOutcome | None
    correction_feedback: list[str]
    retry_count: int
    escalation_reasons: list[str]
    needs_human_review: bool
    short_circuited: bool
    grounding_status: GroundingStatus
    report: AuditReport
```

```mermaid
flowchart TD
    START([START]) --> PrefilterGate["prefilter_gate"]
    PrefilterGate -- "requires_llm_audit == False (and not forced)" --> ShortCircuit["finalize_short_circuit (€0)"]
    PrefilterGate -- "requires_llm_audit == True" --> RouteAndRetrieve["route_and_retrieve (hybrid_search)"]
    RouteAndRetrieve --> ResolveXRefs["resolve_cross_references (same-norm -> public_law fallback)"]
    ResolveXRefs -- "0 active chunks" --> EmptyFailSafe["finalize_empty_retrieval (needs_human_review=True)"]
    ResolveXRefs -- ">= 1 active chunks" --> Guardrail["apply_owasp_guardrail (nonce XML)"]
    Guardrail --> AuditLLM["audit_with_llm (LCEL structured output)"]
    AuditLLM --> VerifyCitations["verify_citations (verify_finding_citation)"]
    VerifyCitations -- "rejected > 0 AND retry_count < max_citation_retries" --> AuditLLM
    VerifyCitations -- "all verified OR retries exhausted (fail-closed)" --> Finalize["finalize_audit_report"]
    ShortCircuit --> END([END])
    EmptyFailSafe --> END
    Finalize --> END
```

#### Two-Pass Cross-Reference Resolution Algorithm (`resolve_cross_references` node)
To honor the `[REQ-04]` clarification cleanly without infinite loops or tenant leaks:
1. Maintain `visited_same_norm: set[tuple[str, str]]` (seeded with every `(chunk.norm_name, chunk.article_ref)` already in `retrieved_chunks`), `visited_public_refs: set[str]` (for `public_law` fallback keys), `known_chunk_ids: set[UUID]`, and `unresolved: list[str]`.
2. For each hop `0 .. max_cross_ref_hops - 1`:
   - **Pass A (Same-Norm Lookup):** Collect unvisited canonical references grouped by `source_chunk.norm_name`. For each `(norm_name, refs)`, call `NormativeRepository.find_by_article_refs(tenant_id, norm_name, refs, audit_date)`. Run `validate_chunk_scope(...)`. Mark returned `(chunk.norm_name, chunk.article_ref)` as resolved and append new chunks (respecting `max_retrieved_chunks`).
   - **Pass B (`public_law` Cross-Norm Fallback):** Any canonical ref queried in Pass A that returned **zero** chunks under `source_chunk.norm_name` (and is not yet in `visited_public_refs`) is batched into `pending_public_refs` (preserving deterministic order). Call `NormativeRepository.find_public_law_by_article_refs(pending_public_refs, audit_date)`. Run `validate_chunk_scope(...)` (confirming `source_type == PUBLIC_LAW` and `is_active_on(audit_date)`). Mark `visited_public_refs.update(pending_public_refs)` and add newly discovered chunks (marking `via_cross_reference=True` in provenance).
   - **Unresolved Recording:** Any ref absent from both Pass A and Pass B results is recorded once in `unresolved_cross_references` (e.g., `"Corporate Internal AI Governance Policy -> Art. 999"`).

### 4.2 PostgreSQL Schema, Least-Privilege Roles & Loopback Binding (`scripts/init-db.sql`, `docker-compose.yml`, `normative_repository.py`)
Add idempotent partial index and least-privilege roles to `scripts/init-db.sql`:
```sql
CREATE INDEX IF NOT EXISTS idx_normative_chunks_public_article_temporal
    ON normative_chunks (article_ref, valid_from, valid_until)
    WHERE source_type = 'public_law';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_ingest') THEN
        CREATE ROLE clausecheck_ingest NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clausecheck_audit_ro') THEN
        CREATE ROLE clausecheck_audit_ro NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON TABLE normative_chunks FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE normative_chunks TO clausecheck_ingest;
GRANT SELECT ON TABLE normative_chunks TO clausecheck_audit_ro;
```
- **No Hardcoded Passwords:** Roles use `NOLOGIN` in `init-db.sql`; runtime login credentials or role memberships are provisioned externally via environment/DBA configuration. Running `init-db.sql` twice MUST remain 100% idempotent.
- **Loopback Binding (`docker-compose.yml`):** Bind PostgreSQL strictly to `"127.0.0.1:5432:5432"` so the database port is never exposed on `0.0.0.0`.
- **Repository (`PostgresNormativeRepository`):**
  - Validate `tenant_id` via `validate_tenant_id()` (`^[a-zA-Z0-9_-]{1,64}$`) before opening any DB session.
  - Implement `find_public_law_by_article_refs(self, article_refs: Sequence[str], as_of_date: date) -> list[NormativeChunk]`: canonicalize `article_refs`, short-circuit `[]` without DB I/O, filter `source_type = 'public_law'`, `valid_from <= as_of_date`, `(valid_until IS NULL OR valid_until >= as_of_date)`, and order deterministically by `(hierarchy_level ASC, norm_name ASC, article_ref ASC, valid_from DESC, id ASC)`.

### 4.3 Configuration & Resilient LLM Adapters (`src/infrastructure/config.py`, `src/infrastructure/llm/`)
- `LLMSettings(BaseSettings)`:
  - `llm_provider: Literal["gemini", "ollama", "groq"] = "gemini"`
  - `llm_model: str = "gemini-3.5-flash-lite"`
  - `google_api_key: SecretStr | None = None`
  - `groq_api_key: SecretStr | None = None`
  - `ollama_base_url: str = "http://localhost:11434"` (validated via `urllib.parse.urlsplit` to enforce `scheme in {"http", "https"}` and non-empty `hostname`, raising `LLMProviderError` otherwise)
  - `llm_temperature: float = 0.0` (validated `0.0 <= t <= 1.0`)
  - `llm_timeout_seconds: float = 30.0` (validated `> 0`)
  - `llm_max_retries: int = 3` (validated `>= 0`)
- `AuditEngineSettings(BaseSettings)`:
  - `audit_max_queries: int = 5`, `audit_hybrid_search_limit: int = 8`, `audit_max_retrieved_chunks: int = 20`, `audit_max_cross_ref_hops: int = 1`, `audit_max_citation_retries: int = 2`
  - `audit_max_inline_files: int = 50`, `audit_max_inline_file_bytes: int = 262_144`, `audit_max_inline_total_bytes: int = 1_048_576`
  - `audit_max_untrusted_chars: int = 12_000`, `audit_max_code_chars: int = 12_000`
- `SecuritySettings(BaseSettings)`:
  - `environment: Literal["production", "development"] = "production"` (Security by Default)
  - `api_keys_json: SecretStr | None = None` (JSON map of `{api_key: tenant_id}` parsed safely; empty/missing in `"production"` fails closed with HTTP `503`)
  - `allow_dev_unauthenticated: bool = False` (honored ONLY when `environment == "development"`)
  - `rate_limit_requests: int = 30`, `rate_limit_window_seconds: int = 60`
- **Adapters:**
  - `GeminiComplianceAuditorLLM`: uses `ChatGoogleGenerativeAI(..., temperature=0.0, timeout=...).with_structured_output(AuditLLMOutput)` (LCEL, zero `LLMChain`) wrapped with `tenacity.AsyncRetrying`. Missing `GOOGLE_API_KEY` raises `LLMProviderError` immediately without logging secrets.
  - `OllamaComplianceAuditorLLM` & `GroqComplianceAuditorLLM`: async `httpx.AsyncClient` adapters configured with granular `httpx.Timeout(connect=5.0, read=llm_timeout_seconds, write=10.0, pool=5.0)`, posting structured JSON Schema (`AuditLLMOutput.model_json_schema()`) with `temperature=0.0`, `tenacity` backoff, and strict `AuditLLMOutput.model_validate_json(...)` parsing.

### 4.4 Hardened FastAPI REST API (`src/infrastructure/entrypoints/api/`), `InMemoryArtifactScanner` & Thin CLI (`cli/audit.py`)
- **HTTP Schemas (`schemas.py`):**
  ```python
  class HealthResponse(BaseModel):
      model_config = ConfigDict(frozen=True, extra="forbid")
      status: Literal["ok"] = "ok"
      service: str = "clausecheck-audit-api"
      version: str = "0.1.0"

  class AuditHttpRequest(BaseModel):
      model_config = ConfigDict(frozen=True, extra="forbid")
      tenant_id: str  # validated via validate_tenant_id (^[a-zA-Z0-9_-]{1,64}$)
      audit_date: date | None = None
      tenant_approved_providers: list[str] | None = None
      prefilter_assessment: PrefilterAssessment | None = None
      inline_payload: InlineRepositoryPayload | None = None
      force_llm_audit: bool = False
      # NOTE: repository_path is deliberately absent; extra="forbid" rejects it with 422.

  class ErrorResponse(BaseModel):
      model_config = ConfigDict(frozen=True, extra="forbid")
      error_code: str
      detail: str
  ```
- **API Security Controls (`security.py` & `app.py`):**
  - **Environment Doc Disabling:** Pass `docs_url=None`, `redoc_url=None`, `openapi_url=None` to `FastAPI(...)` whenever `security_settings.environment == "production"`.
  - **Defensive Security Headers (`SecurityHeadersMiddleware`):** Attach `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`, and `Referrer-Policy: no-referrer` to every HTTP response.
  - **Constant-Time `X-API-Key` Auth (`ApiKeyAuthenticator`):** Compare header `X-API-Key` against configured keys using `hmac.compare_digest`: missing/invalid -> `401 Unauthorized`; valid key whose bound `tenant_id != request.tenant_id` -> `403 Forbidden`; unconfigured key store in `"production"` -> `503 Service Unavailable`.
  - **Sliding-Window Rate Limiter (`InMemoryRateLimiter`):** Enforce per-IP and per-tenant request ceilings -> `429 Too Many Requests` with `Retry-After` header.
  - **Payload Bounds & Error Mapping:** Enforce `AuditEngineSettings` bounds on `inline_payload` -> `413 Payload Too Large`; map `TenantIsolationViolationError`, `InvalidQueryError`, `TemporalValidityError`, `RepositoryScanError` -> `422 Unprocessable Entity`; map `EmbeddingProviderError`, `LLMProviderError`, `AuditEngineError`, `SQLAlchemyError` -> `502`/`503` with sanitized `ErrorResponse` (zero stack traces or secrets).
- **AST DoS Defense (`InMemoryArtifactScanner`):** Catch `(SyntaxError, ValueError, RecursionError, MemoryError)` during `ast.parse()` over untrusted inline Python files, emitting `SYNTAX_ERROR` / `MALFORMED_MANIFEST` warnings without crashing.
- **Thin CLI (`src/infrastructure/entrypoints/cli/audit.py`):**
  - `clausecheck-audit --tenant-id <id> --repo <path> [--audit-date YYYY-MM-DD] [--approved-provider <slug>] [--force-llm]` -> runs `RunComplianceAuditUseCase` locally and prints `AuditReport.model_dump_json(indent=2)`.

### 4.5 Structured Logging, In-Memory Security Counters, Container & CI Hardening
- **Logging (`src/infrastructure/logging.py`):** `LogRedactionFilter` + `JsonLogFormatter` redacting `GOOGLE_API_KEY`, `GROQ_API_KEY`, `Bearer ...`, `X-API-Key`, and `postgresql(+asyncpg)?://user:pass@...` URI credentials in emitted JSON log records.
- **Observability (`src/infrastructure/observability/metrics.py`):** Thread/async-safe `SecurityMetricsRegistry` (`threading.Lock` + `dict[str, int]` counters for `audit_requests_total`, `audit_short_circuited_total`, `auth_failures_total`, `rate_limited_total`, `prompt_breakout_neutralized_total`, `citation_retries_total`, `citation_rejected_total`) exposing immutable `snapshot() -> dict[str, int]`.
- **Container (`Dockerfile` + `.dockerignore`):** Multi-stage Python 3.12-slim builder -> minimal runtime image running as dedicated non-root user (`clausecheck`), zero `.env`/`.git`/`tests`/`specs` in context, uvicorn entrypoint respecting `ENVIRONMENT="production"`.
- **CI & Threat Model:** `.github/workflows/ci.yml` executes `bandit -c pyproject.toml -r src -ll`, `pip-audit --strict --skip-editable`, and Trivy image scan (`exit-code: "1"`, `severity: "HIGH,CRITICAL"`); `docs/security/threat-model.md` documents STRIDE + OWASP LLM/API mitigations cross-linked to `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md`.

---

## 5. Traceability Matrix

| Req ID | Layer / Module | Exact Classes / Functions / Contracts | Verification Target |
| :--- | :--- | :--- | :--- |
| `[REQ-01]` | Domain / App / Infra | `validate_tenant_id`, `RunComplianceAuditRequest`, `RunComplianceAuditUseCase`, `LangGraphAuditEngine._prefilter_gate` | Unit + Graph tests (`AC-01`) |
| `[REQ-02]` | Domain / Infra | `build_retrieval_queries`, `LangGraphAuditEngine._route_and_retrieve` | Unit + Graph tests (`AC-02`) |
| `[REQ-03]` | Domain / Infra | `validate_chunk_scope`, `NormativeRepository.hybrid_search`, `EmbeddingProvider.embed_query` | Unit + Integration tests (`AC-02`, `AC-03`) |
| `[REQ-04]` | Domain / Infra / SQL | `NormativeRepository.find_by_article_refs`, `find_public_law_by_article_refs`, `PostgresNormativeRepository`, `LangGraphAuditEngine._resolve_cross_references`, `scripts/init-db.sql` | Unit + Integration + Graph tests (`AC-03`, `AC-04`) |
| `[REQ-05]` | Domain / Infra | `prompt_guardrail.py` (`generate_crypto_nonce`, `sanitize_untrusted_text`, `build_guardrailed_payload`), `GuardrailedPromptPayload` | Unit + Adversarial breakout tests (`AC-05`) |
| `[REQ-06]` | Domain / Infra | `ComplianceAuditorLLM`, `prompts.py`, `GeminiComplianceAuditorLLM`, `LangGraphAuditEngine._finalize_empty_retrieval` | Unit + Graph tests (`AC-06`, `AC-08`) |
| `[REQ-07]` | Domain / Infra | `verify_candidate_findings`, `verify_finding_citation`, `AuditReport._enforce_fail_closed_citations`, `LangGraphAuditEngine._verify_citations` | Unit + Graph retry/fail-closed tests (`AC-07`) |
| `[REQ-08]` | Domain / Infra | `AuditEngine`, `LangGraphAuditEngine`, `AuditGraphState` (`StateGraph`) | Graph topology & state-transition tests (`AC-01`–`AC-08`) |
| `[REQ-09]` | Infra | `LLMSettings`, `AuditEngineSettings`, `create_auditor_llm`, `GeminiComplianceAuditorLLM`, `OllamaComplianceAuditorLLM`, `GroqComplianceAuditorLLM` | Unit adapter & config tests (`AC-09`, `AC-12`) |
| `[REQ-10]` | Infra / App | `AuditHttpRequest`, `create_app`, `GET /health`, `POST /api/v1/audit`, `InMemoryArtifactScanner`, `cli/audit.py` | FastAPI TestClient & CLI tests (`AC-09`, `AC-12`) |
| `[REQ-11]` | All Layers / Tests | `tests/unit/test_domain_purity.py` (`src/domain/` + `src/application/` AST checks), `bandit`, `pip-audit --strict --skip-editable` | `ruff`, `mypy`, `bandit`, `pip-audit`, `pytest` (`AC-10`) |
| `[REQ-12]` | Domain / Infra API | `validate_tenant_id` (`^[a-zA-Z0-9_-]{1,64}$`), `ApiKeyAuthenticator` (`hmac.compare_digest`), `InMemoryRateLimiter` | Unit auth, 401/403/422/429 & fail-closed tests (`AC-11`) |
| `[REQ-13]` | Infra | `SecuritySettings` (`environment="production"`), `SecurityHeadersMiddleware`, `InMemoryArtifactScanner` AST DoS catch, `ollama_base_url` + `httpx.Timeout` | Unit API hardening, AST DoS & URL validation tests (`AC-12`) |
| `[REQ-14]` | Infra | `LogRedactionFilter`, `JsonLogFormatter`, `SecurityMetricsRegistry` | Unit logging redaction & metrics counter tests (`AC-13`) |
| `[REQ-15]` | Infra / DevSecOps / Docs | `scripts/init-db.sql` roles, `docker-compose.yml`, `Dockerfile`, `.dockerignore`, `.github/workflows/ci.yml`, `ADR-0005`, `docs/security/threat-model.md` | Integration DB role tests + CI/container unit checks (`AC-14`) |
