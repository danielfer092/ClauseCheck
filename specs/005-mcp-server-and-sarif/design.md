# Technical Design: MCP Server, Transparency Generators, SARIF v2.1.0 & Reusable CI/CD Gate (`005-mcp-server-and-sarif`)

- **Spec:** `specs/005-mcp-server-and-sarif/spec.md` (`spec_approved: true`)
- **Binding ADRs:** `ADR-0001`, `ADR-0002`, `ADR-0004`, `ADR-0005`, `ADR-0006`, and `ADR-0007` (`Proposed`, authored alongside this design)
- **Target SDK Baseline:** `mcp==2.3.0` (`mcp.server.mcpserver.MCPServer`, `ResourceSecurity`, `TransportSecuritySettings`, `TokenVerifier`, `AuthSettings`) — no downgrade to `mcp<2`.

---

## 1. Architecture Overview & Layer Mapping

### 1.1 Hexagonal Component & Data Flow Diagram

```mermaid
flowchart LR
    subgraph Clients["External Delivery Consumers"]
        IDE["IDE / Agent Client\n(Claude Code, OpenCode, Cursor/Antigravity)"]
        Remote["Remote MCP Client\n(Sprint 6 Streamable HTTP)"]
        GH["GitHub Actions\n(compliance-gate.yml + action.yml)"]
    end

    subgraph Infra["src/infrastructure/ (Adapters & Entrypoints)"]
        MCPStdio["entrypoints/mcp/server.py\nMCPServer (stdio, stderr-only)"]
        MCPRemote["entrypoints/mcp/server.py\nstreamable_http_app (no disk I/O)"]
        MCPSec["entrypoints/mcp/security.py\nWorkspace Confinement & Auth Seam"]
        CLIAudit["entrypoints/cli/audit.py\nArtifact Export + Exit Code 2 Gate"]
        Scrubber["observability/scrubber.py\nScrubberAdapter (scrub_text)"]
        Telemetry["observability/composite.py\nTelemetryPort (surface='mcp'|'cli')"]
        PG["persistence/postgres/\nPostgresNormativeRepository"]
        Engine["audit/graph.py\nLangGraphAuditEngine"]
    end

    subgraph App["src/application/ (Pure Use Cases & DTOs)"]
        AuditUC["RunComplianceAuditUseCase"]
        PrefilterUC["RunPrefilterScanUseCase"]
        QueryUC["QueryNormativeCorpusUseCase"]
        ArtifactUC["GenerateComplianceArtifactsUseCase"]
    end

    subgraph Domain["src/domain/ (Pure Stdlib + Pydantic — Zero I/O, Zero mcp)"]
        Entities["AuditReport, AuditFinding,\nPrefilterAssessment, NormativeChunk,\nComplianceArtifactBundle"]
        Sarif["services/sarif_exporter.py\nOASIS SARIF v2.1.0"]
        Transp["services/transparency_generator.py\nModel Card, Art. 50, PR Summary"]
        Sanitizer["services/artifact_sanitizer.py\nPOSIX URI, HTML/MD/GHA Escape, Risk Gate"]
        Ports["ports/telemetry.py, normative_repository.py,\ncompliance_artifacts.py (TextScrubberPort)"]
    end

    IDE -->|JSON-RPC stdio| MCPStdio
    Remote -->|HTTPS + Bearer| MCPRemote
    GH -->|uv run cli.audit| CLIAudit

    MCPStdio --> MCPSec
    MCPRemote --> MCPSec
    MCPStdio --> AuditUC & PrefilterUC & QueryUC & ArtifactUC
    MCPRemote --> AuditUC & PrefilterUC & QueryUC & ArtifactUC
    CLIAudit --> AuditUC & ArtifactUC

    MCPStdio & MCPRemote & CLIAudit --> Telemetry
    ArtifactUC --> Scrubber

    AuditUC --> Engine
    QueryUC --> PG
    ArtifactUC --> Sarif & Transp & Sanitizer
    Sarif & Transp --> Entities & Sanitizer & Ports
```

### 1.2 Exact File Plan Across Hexagonal Layers

| Layer / Area | Path | Action | Responsibility |
| :--- | :--- | :--- | :--- |
| **Domain** | `src/domain/exceptions.py` | Modify | Add `ArtifactExportError(DomainError)` and `MCPBoundaryError(DomainError)`. |
| **Domain** | `src/domain/entities/artifacts.py` | Create | Pure immutable DTOs: `ComplianceArtifactFormat`, `RiskGateThreshold`, `ComplianceArtifactBundle`, `NormativeQueryResultItem`. |
| **Domain** | `src/domain/ports/compliance_artifacts.py` | Create | Pure `TextScrubberPort(Protocol)` abstracting secret redaction without importing `infrastructure`. |
| **Domain** | `src/domain/services/artifact_sanitizer.py` | Create | Pure `normalize_sarif_relative_uri`, `escape_markdown_and_html`, `neutralize_github_workflow_commands`, `evaluate_risk_gate`. |
| **Domain** | `src/domain/services/sarif_exporter.py` | Create | Pure OASIS SARIF v2.1.0 serializer (`export_audit_report_to_sarif`) with fail-closed citation guard and SHA-256 `partialFingerprints`. |
| **Domain** | `src/domain/services/transparency_generator.py` | Create | Pure deterministic generators: `generate_model_card_markdown`, `generate_art50_transparency_notice_markdown`, `generate_pr_summary_markdown` (`<!-- clausecheck-compliance-summary -->`). |
| **Domain** | `src/domain/entities/__init__.py`, `src/domain/ports/__init__.py`, `src/domain/services/__init__.py` | Modify | Export new Sprint 5 domain symbols cleanly. |
| **Application** | `src/application/dtos/artifacts.py` | Create | `GenerateComplianceArtifactsRequest`, `QueryNormativeCorpusRequest`, `QueryNormativeCorpusResponse`. |
| **Application** | `src/application/use_cases/generate_compliance_artifacts.py` | Create | `GenerateComplianceArtifactsUseCase` (stateless, zero disk I/O, zero LLM calls). |
| **Application** | `src/application/use_cases/query_normative_corpus.py` | Create | `QueryNormativeCorpusUseCase` (multi-tenant + bi-temporal hybrid search + scope defense-in-depth). |
| **Application** | `src/application/dtos/__init__.py`, `src/application/use_cases/__init__.py` | Modify | Export new DTOs and use cases. |
| **Infrastructure** | `src/infrastructure/config.py` | Modify | Add `MCPSettings(BaseSettings)` for dual-transport configuration and workspace confinement. |
| **Infrastructure** | `src/infrastructure/observability/scrubber.py` | Modify | Add lightweight `DefaultTextScrubber` implementing `TextScrubberPort` delegating to `scrub_text`. |
| **Infrastructure** | `src/infrastructure/entrypoints/mcp/security.py` | Create | `resolve_confined_workspace_path`, `resolve_confined_output_file`, `enforce_stdio_stderr_isolation`, `build_resource_security`, `build_remote_transport_security`, `validate_remote_auth_posture`. |
| **Infrastructure** | `src/infrastructure/entrypoints/mcp/schemas.py` | Create | Pydantic v2 structured output schemas for MCP tool responses. |
| **Infrastructure** | `src/infrastructure/entrypoints/mcp/server.py` | Create | `MCPServerDependencies`, `create_mcp_server`, `create_streamable_http_app`, `run_stdio_server`, and `python -m infrastructure.entrypoints.mcp.server` CLI entrypoint. |
| **Infrastructure** | `src/infrastructure/entrypoints/mcp/__init__.py` | Modify | Export MCP server factory and dependency bundle. |
| **Infrastructure** | `src/infrastructure/entrypoints/cli/audit.py` | Modify | Add `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`, `--fail-on-risk`; persist artifacts BEFORE returning exit code `2`. |
| **Templates** | `docs/mcp/README.md`, `docs/mcp/claude-code.mcp.json`, `docs/mcp/opencode.json`, `docs/mcp/cursor-antigravity.mcp.json` | Create | Zero-friction secret-free IDE/agentic client templates (`uv run` `stdio`, `MCP_ALLOWED_ROOT`). |
| **CI/CD** | `.github/actions/clausecheck-audit/action.yml` | Create | Hardened composite GitHub Action executing ClauseCheck CLI and exposing gate exit code + artifact paths. |
| **CI/CD** | `.github/workflows/compliance-gate.yml` | Create | Hardened reusable workflow (`on: workflow_call`): SHA-40 pinned actions, minimal `permissions`, `env:` inputs, `upload-sarif` (`if: always()`), idempotent PR comment upsert, fail-closed merge block. |
| **Tests** | `tests/unit/test_domain_purity.py` | Modify | Add `"mcp"` to `FORBIDDEN_DOMAIN_IMPORTS`. |
| **Tests** | `tests/unit/test_sarif_exporter.py`, `test_transparency_generators.py`, `test_mcp_server.py`, `test_cli_entrypoints.py`, `test_container_and_ci_security.py` | Create / Modify | Unit and static security tests covering `[REQ-01]`..`[REQ-11]`. |
| **Tests (E2E)** | `tests/e2e/test_mcp_server_e2e.py`, `tests/e2e/test_sarif_and_artifacts_e2e.py` | Create | Real `uv run` subprocess E2E suites (`@pytest.mark.e2e`) for MCP `stdio` and CLI SARIF/transparency/gate. |

---

## 2. Domain Models, Value Objects & Pure Services (`src/domain/`)

All modules under `src/domain/` import **ONLY** Python stdlib (`datetime`, `hashlib`, `re`, `typing`, `uuid`, `collections.abc`) and `pydantic`. Zero I/O, zero `os`/`sys`/`pathlib`, and zero `mcp` imports.

### 2.1 Custom Exceptions (`src/domain/exceptions.py`)

```python
class ArtifactExportError(DomainError):
    """Raised when compliance artifact serialization or export preconditions fail."""


class MCPBoundaryError(DomainError):
    """Raised when an MCP transport, workspace confinement, or auth boundary is violated."""
```

### 2.2 Artifact & Query Value Objects (`src/domain/entities/artifacts.py`)

```python
ComplianceArtifactFormat = Literal[
    "sarif",
    "model_card",
    "transparency_notice",
    "pr_summary",
]
RiskGateThreshold = Literal["UNACCEPTABLE", "HIGH", "LIMITED", "NONE"]

class ComplianceArtifactBundle(BaseModel):
    """Stateless structured bundle of deterministic compliance artifacts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_name: str
    audit_date: date
    overall_risk_level: RiskLevel
    grounding_status: GroundingStatus
    needs_human_review: bool
    verified_findings_count: int = Field(ge=0)
    sarif_report: dict[str, Any] | None = None
    model_card_markdown: str | None = None
    transparency_notice_markdown: str | None = None
    pr_summary_markdown: str | None = None


class NormativeQueryResultItem(BaseModel):
    """Sanitized read-only normative clause returned by temporal hybrid lookup."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: UUID
    norm_name: str
    article_ref: str
    source_type: SourceType
    hierarchy_level: HierarchyLevel
    valid_from: date
    valid_until: date | None = None
    cross_references: list[str] = Field(default_factory=list)
    excerpt: str = Field(min_length=1, max_length=1200)
```

### 2.3 Pure Sanitizer & Gate Rules (`src/domain/services/artifact_sanitizer.py`)

- **`normalize_sarif_relative_uri(raw_path: str) -> tuple[str, bool]`**
  - Returns `(normalized_uri, was_neutralized)`.
  - Strips whitespace, replaces `\` with `/`, strips leading `./` segments.
  - Rejects and deterministically neutralizes to `("_redacted_unsafe_path_", True)` if:
    - empty after trimming,
    - contains NUL (`\x00`) or ASCII control characters (`0x00–0x1F`, `0x7F`),
    - contains `..` path segment,
    - starts with `/` or `~`,
    - contains a Windows drive letter prefix (`^[A-Za-z]:`), or
    - contains a URI scheme (`://`, e.g. `file://`, `http://`).
  - Otherwise collapses redundant `/` and returns `(clean_relative_posix, False)`.
- **`neutralize_github_workflow_commands(text: str) -> str`**
  - Escapes workflow command prefixes matching `::(error|warning|notice|debug|set-output|set-env|add-mask|save-state|group|endgroup|stop-commands|add-path)\b` (case-insensitive) by inserting a safe break (`\:\:`) so untrusted repo text can never inject GitHub Actions commands.
- **`escape_markdown_and_html(text: str, *, inline_table: bool = False) -> str`**
  - Strips NUL and non-whitespace ASCII control chars (`\x00–\x08`, `\x0B`, `\x0C`, `\x0E–\x1F`, `\x7F`).
  - Escapes `<` -> `&lt;` and `>` -> `&gt;` (neutralizing raw HTML / `<script>`).
  - Applies `neutralize_github_workflow_commands`.
  - When `inline_table=True`, collapses newlines to spaces and escapes `|` -> `\|`, `` ` `` -> `` \` ``, `[` / `]` to prevent Markdown table/link breakout.
- **`evaluate_risk_gate(report: AuditReport, threshold: RiskGateThreshold) -> bool`**
  - `RISK_RANK = {MINIMAL: 0, LIMITED: 1, HIGH: 2, UNACCEPTABLE: 3}`.
  - Returns `False` when `threshold == "NONE"`.
  - Otherwise returns `True` (gate blocked -> CLI exit code `2`) if `report.grounding_status == GroundingStatus.FAILED` OR `RISK_RANK[report.overall_risk_level] >= RISK_RANK[threshold]`.

### 2.4 Pure OASIS SARIF v2.1.0 Exporter (`src/domain/services/sarif_exporter.py`)

```python
RISK_TO_SARIF_LEVEL: Final[dict[RiskLevel, Literal["error", "warning", "note"]]] = {
    RiskLevel.UNACCEPTABLE: "error",
    RiskLevel.HIGH: "error",
    RiskLevel.LIMITED: "warning",
    RiskLevel.MINIMAL: "note",
}

def build_sarif_rule_id(violated_clause_ref: str) -> str:
    """Derive a stable, canonical ruleId (e.g., 'CLAUSECHECK-EU-AI-ACT-ART-5') from clause ref."""

def compute_sarif_fingerprint(
    *,
    rule_id: str,
    normalized_uri: str,
    line_number: int | None,
    chunk_id: UUID,
) -> str:
    """Compute deterministic SHA-256 hex primaryLocationLineHash for Code Scanning deduplication."""

def export_audit_report_to_sarif(
    report: AuditReport,
    *,
    tool_name: str = "ClauseCheck",
    tool_version: str = "0.1.0",
    information_uri: str = "https://github.com/danielfer092/ClauseCheck",
    text_scrubber: TextScrubberPort | None = None,
) -> dict[str, Any]:
    """Serialize a verified AuditReport into OASIS SARIF v2.1.0 JSON structure."""
```

- **Fail-Closed Verification Check:** Iterates every `finding` in `report.findings` and explicitly raises `UnverifiedCitationError` if `not finding.citation_verified or finding.chunk_id is None or finding.version_date is None` (defense-in-depth beyond `AuditReport` validator).
- **Schema Structure:**
  - `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`, `"version": "2.1.0"`.
  - `runs[0].tool.driver`: `name`, `version`, `informationUri`, deduplicated `rules[]` (ordered deterministically by `id`).
  - `runs[0].results[]`: `ruleId`, `level`, `message.text` (scrubbed via `text_scrubber` if supplied + control chars stripped), `locations[0].physicalLocation` (`artifactLocation.uri` via `normalize_sarif_relative_uri`, optional `region.startLine`), `partialFingerprints.primaryLocationLineHash`, and `properties` (`risk_level`, `violated_clause_ref`, `chunk_id`, `version_date`, `citation_verified`, `needs_human_review`, `required_artifact`, `path_neutralized`).
  - `runs[0].properties`: `repository_name`, `audit_date`, `overall_risk_level`, `grounding_status`, `short_circuited`, `needs_human_review`, `rejected_findings_count`, `retrieved_chunks_count` (never raw `tenant_id` secrets or `.env` values).

### 2.5 Pure Transparency & PR Summary Generators (`src/domain/services/transparency_generator.py`)

```python
PR_COMMENT_MARKER: Final[str] = "<!-- clausecheck-compliance-summary -->"

def generate_model_card_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str: ...

def generate_art50_transparency_notice_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str: ...

def generate_pr_summary_markdown(
    report: AuditReport,
    *,
    text_scrubber: TextScrubberPort | None = None,
) -> str: ...
```

- Every generator:
  1. Re-verifies `finding.citation_verified is True` (raising `UnverifiedCitationError` fail-closed on violation).
  2. Preserves `needs_human_review=True` and `grounding_status != VERIFIED` via a prominent top-level escalation callout listing escaped `escalation_reasons`.
  3. Escapes all untrusted text via `escape_markdown_and_html(...)` and runs `text_scrubber.scrub(...)` when provided.
  4. `generate_pr_summary_markdown` ALWAYS begins with line 1 `<!-- clausecheck-compliance-summary -->` so the GitHub Actions comment step locates and updates the existing comment idempotently.

---

## 3. Domain Ports & Application Contracts (`src/domain/ports/` & `src/application/`)

### 3.1 Pure Domain Port (`src/domain/ports/compliance_artifacts.py`)

```python
@runtime_checkable
class TextScrubberPort(Protocol):
    """Pure domain port for redacting secrets/credentials from exported artifact text."""

    def scrub(self, text: str) -> str:
        """Return a redacted version of text without exposing credentials or secrets."""
        ...
```

### 3.2 Application DTOs (`src/application/dtos/artifacts.py`)

```python
class GenerateComplianceArtifactsRequest(BaseModel):
    """Input contract for stateless compliance artifact generation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    audit_report: AuditReport
    include_sarif: bool = True
    include_model_card: bool = False
    include_transparency_notice: bool = False
    include_pr_summary: bool = False
    tool_version: str = "0.1.0"

    @model_validator(mode="after")
    def _require_at_least_one_artifact(self) -> GenerateComplianceArtifactsRequest:
        if not any((
            self.include_sarif,
            self.include_model_card,
            self.include_transparency_notice,
            self.include_pr_summary,
        )):
            raise ArtifactExportError("At least one compliance artifact format must be requested.")
        return self


class QueryNormativeCorpusRequest(BaseModel):
    """Input contract for read-only temporal multi-tenant regulatory lookup."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    query: str = Field(min_length=1, max_length=1000)
    as_of_date: date | None = None
    limit: int = Field(default=5, ge=1, le=20)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_tenant(cls, value: object) -> str:
        return validate_tenant_id(value)

    @field_validator("query", mode="before")
    @classmethod
    def _strip_query(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise InvalidQueryError("query must be a non-empty string.")
        return value.strip()


class QueryNormativeCorpusResponse(BaseModel):
    """Read-only regulatory lookup result enforcing tenant and temporal bounds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    as_of_date: date
    total_returned: int = Field(ge=0)
    items: list[NormativeQueryResultItem] = Field(default_factory=list)
```

### 3.3 Application Use Cases (`src/application/use_cases/`)

- **`GenerateComplianceArtifactsUseCase`**:
  - `__init__(self, *, text_scrubber: TextScrubberPort | None = None)`
  - `def execute(self, request: GenerateComplianceArtifactsRequest) -> ComplianceArtifactBundle`
  - Purely stateless, zero disk I/O, zero LLM/DB calls; safe for both `stdio`, remote `streamable_http`, and CLI.
- **`QueryNormativeCorpusUseCase`**:
  - `__init__(self, *, embedding_provider: EmbeddingProvider, normative_repository: NormativeRepository, text_scrubber: TextScrubberPort | None = None)`
  - `async def execute(self, request: QueryNormativeCorpusRequest) -> QueryNormativeCorpusResponse`
  - Defaults `as_of_date = datetime.now(UTC).date()` if `None`.
  - Embeds `request.query` via `embedding_provider.embed_texts([request.query])`, queries `normative_repository.hybrid_search(tenant_id=request.tenant_id, query_text=request.query, query_embedding=vector, as_of_date=effective_date, limit=request.limit)`.
  - Applies defense-in-depth `validate_chunk_scope(chunk, tenant_id=request.tenant_id, audit_date=effective_date)` before mapping each chunk to `NormativeQueryResultItem` with a bounded, scrubbed `excerpt` (`<= 1000` chars).

---

## 4. Infrastructure Design: `MCPSettings`, `MCPServer`, CLI & CI/CD

### 4.1 Configuration Schema (`MCPSettings` in `src/infrastructure/config.py`)

```python
class MCPSettings(BaseSettings):
    """Typed configuration for ClauseCheck MCPServer dual-transport and workspace confinement."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    mcp_transport: Literal["stdio", "streamable_http"] = "stdio"
    mcp_allowed_root: str | None = None
    mcp_host: str = "127.0.0.1"
    mcp_port: int = Field(default=8001, ge=1, le=65535)
    mcp_streamable_http_path: str = "/mcp"
    mcp_max_request_body_bytes: int = Field(default=1_048_576, ge=4096, le=4_194_304)
    mcp_allowed_hosts: list[str] = Field(
        default_factory=lambda: ["127.0.0.1:*", "localhost:*"]
    )
    mcp_allowed_origins: list[str] = Field(default_factory=list)
    mcp_default_tenant_id: str | None = None
    mcp_allow_local_artifact_writes: bool = False
    mcp_max_query_chars: int = Field(default=1000, ge=10, le=4000)
```

- Validators on `MCPSettings`:
  - `mcp_allowed_root`: rejects NUL/control characters if provided.
  - `mcp_default_tenant_id`: validates via `validate_tenant_id` if provided.
  - `mcp_streamable_http_path`: must start with `/` and contain no `..` or control chars.

### 4.2 MCP Security Module (`src/infrastructure/entrypoints/mcp/security.py`)

- **`resolve_confined_workspace_path(raw_path: str, allowed_root: Path) -> Path`**:
  1. Rejects empty string, NUL bytes, or ASCII control chars (`0x00–0x1F`, `0x7F`).
  2. Resolves `root_resolved = allowed_root.resolve(strict=True)`.
  3. Joins relative paths against `root_resolved` (or checks absolute paths strictly against `root_resolved`).
  4. Walks parent components verifying no intermediate symlink resolves outside `root_resolved`.
  5. Resolves target (`strict=True`), verifies `target.is_dir()` and `target.is_relative_to(root_resolved)`.
  6. Raises `MCPBoundaryError` with a generic, non-host-leaking message on any failure.
- **`resolve_confined_output_file(raw_path: str, allowed_root: Path) -> Path`**:
  - Used **ONLY** when `transport_mode == "stdio"` AND `mcp_allow_local_artifact_writes=True` AND optional `output_dir`/`output_path` is passed to `generate_compliance_artifacts`.
  - Rejects traversal, control chars, escaping symlinks, and any target outside `allowed_root.resolve()`.
- **`enforce_stdio_stderr_isolation(obs_settings: ObservabilitySettings) -> ObservabilitySettings`**:
  - Forces `obs_settings.model_copy(update={"security_audit_stream": "stderr"})`.
  - Re-binds any existing root/package `logging.StreamHandler` pointing at `sys.stdout` to `sys.stderr` and configures `logging.basicConfig(stream=sys.stderr, force=False)` cleanly so JSON-RPC `stdout` stays 100% pure.
- **`build_resource_security() -> ResourceSecurity`**:
  - Returns `ResourceSecurity(reject_path_traversal=True, reject_absolute_paths=True, reject_null_bytes=True)`.
- **`build_remote_transport_security(mcp_settings: MCPSettings) -> TransportSecuritySettings`**:
  - Returns `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=mcp_settings.mcp_allowed_hosts, allowed_origins=mcp_settings.mcp_allowed_origins)`.
- **`validate_remote_auth_posture(mcp_settings: MCPSettings, security_settings: SecuritySettings, token_verifier: TokenVerifier | None) -> None`**:
  - When `mcp_settings.mcp_transport == "streamable_http"` and `security_settings.environment == "production"` and `token_verifier is None`, raises `MCPBoundaryError("Remote streamable_http MCP transport requires a TokenVerifier in production.")`.

### 4.3 MCP Server & Tools (`src/infrastructure/entrypoints/mcp/server.py`)

Built natively on `mcp.server.mcpserver.MCPServer` (`mcp==2.3.0`):

```mermaid
sequenceDiagram
    participant Client as IDE / MCP Client
    participant Server as MCPServer (stdio / streamable_http)
    participant Guard as mcp/security.py + TelemetryPort
    participant UC as Application Use Cases
    participant Domain as Pure Domain Generators

    Client->>Server: JSON-RPC tools/call (audit_repository_snapshot)
    Server->>Guard: start_span("clausecheck.mcp.tool", surface="mcp")
    Guard->>Guard: Validate tenant_id + transport path policy
    alt Path violation or remote repository_path
        Guard->>Guard: emit_security_audit(stderr) -> security.mcp.*
        Guard-->>Client: Sanitized MCP error (scrub_text)
    else Validated input
        Server->>UC: RunComplianceAuditUseCase(surface="mcp")
        opt include_sarif / model_card / transparency_notice
            Server->>UC: GenerateComplianceArtifactsUseCase(report)
            UC->>Domain: SARIF / Model Card / Art. 50 (stateless)
        end
        Server-->>Client: Structured JSON-RPC payload (stdout only)
    end
```

- **Four Registered Tools (`structured_output=True`):**
  1. `audit_repository_snapshot(tenant_id, repository_path=None, inline_payload=None, prefilter_assessment=None, audit_date=None, approved_providers=None, force_llm_audit=False, include_sarif=False, include_model_card=False, include_transparency_notice=False)`
     - Enforces mutual exclusivity of input source, rejects `repository_path` in `streamable_http` (`security.mcp.remote_path_forbidden`), confines `repository_path` to `MCP_ALLOWED_ROOT` in `stdio` (`security.mcp.path_denied`), executes `RunComplianceAuditUseCase(surface="mcp")`, and optionally bundles stateless `ComplianceArtifactBundle`.
  2. `prefilter_repository_snapshot(repository_path=None, inline_payload=None, approved_providers=None)`
     - Zero DB / zero LLM (`€0`) static scan; applies exact same local/remote path boundary rules.
  3. `query_regulations(tenant_id, query, as_of_date=None, limit=5)`
     - Invokes `QueryNormativeCorpusUseCase`; enforces `validate_tenant_id`, `(tenant_id = :tenant_id OR source_type = 'public_law')`, and `as_of_date`; emits zero `internal_policy` text or raw `query` text to telemetry spans/metrics.
  4. `generate_compliance_artifacts(audit_report, include_sarif=True, include_model_card=False, include_transparency_notice=False, include_pr_summary=False, output_dir=None)`
     - **Stateless by default:** Always returns rendered artifacts as structured fields (`sarif_report`, `model_card_markdown`, `transparency_notice_markdown`, `pr_summary_markdown`) in the JSON-RPC response.
     - **Optional local disk write:** If `output_dir` is provided:
       - In `streamable_http` mode: **unconditionally rejected** (`security.mcp.remote_path_forbidden`).
       - In `stdio` mode: permitted ONLY if `mcp_settings.mcp_allow_local_artifact_writes=True` AND `output_dir` passes `resolve_confined_workspace_path(..., allowed_root)`.
- **Telemetry & Lifespan (`ADR-0006`):**
  - Bounded span attributes only: `mcp.tool_name` (enum of 4 tool names), `mcp.transport` (`stdio` | `streamable_http`), `outcome` (`success` | `denied` | `error`). Never `repository_path`, raw `tenant_id`, or `query`.
  - Lifespan shutdown invokes `telemetry.flush()`, `telemetry.shutdown()`, and `await db_manager.dispose()` (when DB was lazily initialized).

### 4.4 CLI Export & Gate Execution Order (`src/infrastructure/entrypoints/cli/audit.py`)

New optional flags added to `_build_parser()`:
- `--sarif-out <path>`
- `--model-card-out <path>`
- `--transparency-notice-out <path>`
- `--pr-comment-out <path>`
- `--fail-on-risk <UNACCEPTABLE|HIGH|LIMITED|NONE>` (default `"NONE"`)

**Mandatory Execution Sequence (Decision #1):**
1. Validate CLI arguments and reject NUL/control chars in any `--*-out` path (exit `1` on invalid input).
2. Run `RunComplianceAuditUseCase.execute(...)` -> `AuditReport`.
3. If any `--*-out` flag is set, run `GenerateComplianceArtifactsUseCase(text_scrubber=DefaultTextScrubber()).execute(...)` and persist all requested artifact files (creating parent directories as needed, UTF-8 encoding).
4. Print `report.model_dump_json(indent=2)` cleanly to `stdout`.
5. Evaluate `evaluate_risk_gate(report, args.fail_on_risk)`:
   - If `True` -> return **`2`** (all artifact files are ALREADY written on disk so CI `upload-sarif` with `if: always()` succeeds!).
   - Else -> return **`0`**.
6. In `finally`: flush/shutdown telemetry and dispose DB manager.

### 4.5 Zero-Friction Client Templates (`docs/mcp/`)

- `docs/mcp/claude-code.mcp.json`: standard `.mcp.json` launching `uv run --directory . python -m infrastructure.entrypoints.mcp.server` with `PYTHONPATH=src` and `MCP_ALLOWED_ROOT=.` (env placeholders only, zero secrets).
- `docs/mcp/opencode.json`: OpenCode `mcp.clausecheck` local command entry.
- `docs/mcp/cursor-antigravity.mcp.json`: `mcpServers.clausecheck` entry for Cursor / Antigravity.
- `docs/mcp/README.md`: copy-paste setup guide (`claude mcp add` snippet + env configuration notes).

### 4.6 Reusable CI/CD Schema (`.github/actions/clausecheck-audit/action.yml` & `.github/workflows/compliance-gate.yml`)

- **Composite Action (`.github/actions/clausecheck-audit/action.yml`):**
  - Inputs: `tenant-id` (required), `repository-path` (default `.`), `audit-date` (optional), `approved-providers` (optional), `fail-on-risk` (default `HIGH`), `force-llm` (default `false`), `sarif-path` (default `clausecheck-results.sarif`), `model-card-path` (default `clausecheck-model-card.md`), `transparency-notice-path` (default `clausecheck-art50-notice.md`), `pr-comment-path` (default `clausecheck-pr-summary.md`).
  - Outputs: `exit-code`, `sarif-path`, `model-card-path`, `transparency-notice-path`, `pr-comment-path`.
  - Runs `uv run python -m infrastructure.entrypoints.cli.audit` with all dynamic inputs bound strictly through `env:` variables (zero `${{ inputs.* }}` inside `run:` shell commands), capturing exit code (`0`, `1`, or `2`) into `$GITHUB_OUTPUT` without masking operational errors (`1`) while letting the calling workflow upload SARIF and post PR comments before failing on `2`.
- **Reusable Workflow (`.github/workflows/compliance-gate.yml`):**
  - Trigger: `on: workflow_call` (never `pull_request_target`) with typed `inputs` and `secrets` (`DATABASE_URL`, `GOOGLE_API_KEY`, `GROQ_API_KEY`, `OBSERVABILITY_HMAC_KEY`).
  - Minimal `permissions`:
    ```yaml
    permissions:
      contents: read
      security-events: write
      pull-requests: write
    ```
  - All `uses:` actions pinned to 40-char commit SHAs (`actions/checkout@<sha>` with `persist-credentials: false`, `astral-sh/setup-uv@<sha>`, `github/codeql-action/upload-sarif@<sha>`, `actions/github-script@<sha>`).
  - Step 1: Checkout (`persist-credentials: false`) + `setup-uv` + `uv sync --frozen`.
  - Step 2: Execute `./.github/actions/clausecheck-audit` (`continue-on-error: false` after capturing `exit-code`).
  - Step 3: Upload SARIF via `github/codeql-action/upload-sarif@<40-char-sha>` with `if: always() && inputs.upload-sarif && hashFiles(steps.audit.outputs.sarif-path) != ''`.
  - Step 4: Idempotent PR comment upsert via `actions/github-script@<40-char-sha>` with `if: always() && inputs.comment-pr && github.event_name == 'pull_request'`, searching existing issue comments for `<!-- clausecheck-compliance-summary -->` and calling `updateComment` if found or `createComment` otherwise.
  - Step 5: Fail-closed gate enforcement step (`if: always()`): exits non-zero if `steps.audit.outputs.exit-code != '0'`.

---

## 5. Requirement Traceability Matrix

| Req ID | Layer / Module(s) | Exact Symbols / Contracts | Verification Target |
| :--- | :--- | :--- | :--- |
| `[REQ-01]` | `src/domain/entities/artifacts.py`, `src/domain/ports/compliance_artifacts.py`, `src/domain/services/{artifact_sanitizer,sarif_exporter,transparency_generator}.py`, `src/application/`, `tests/unit/test_domain_purity.py` | `TextScrubberPort`, `ComplianceArtifactBundle`, `GenerateComplianceArtifactsUseCase`, `QueryNormativeCorpusUseCase`, `FORBIDDEN_DOMAIN_IMPORTS` (`"mcp"`) | `test_domain_purity.py`, unit tests |
| `[REQ-02]` | `src/infrastructure/entrypoints/mcp/{server,security}.py` | `create_mcp_server` (`MCPServer`), `run_stdio_server`, `enforce_stdio_stderr_isolation` | `test_mcp_server.py`, `test_mcp_server_e2e.py` |
| `[REQ-03]` | `src/infrastructure/config.py`, `src/infrastructure/entrypoints/mcp/{security,server}.py` | `MCPSettings`, `resolve_confined_workspace_path`, `resolve_confined_output_file`, `create_streamable_http_app`, `build_resource_security`, `build_remote_transport_security`, `validate_remote_auth_posture` | `test_mcp_server.py`, `test_mcp_server_e2e.py` |
| `[REQ-04]` | `src/infrastructure/entrypoints/mcp/{server,schemas}.py`, `src/application/use_cases/{query_normative_corpus,generate_compliance_artifacts}.py` | `audit_repository_snapshot`, `prefilter_repository_snapshot`, `query_regulations`, `generate_compliance_artifacts` | `test_mcp_server.py`, `test_mcp_server_e2e.py` |
| `[REQ-05]` | `docs/mcp/{README.md,claude-code.mcp.json,opencode.json,cursor-antigravity.mcp.json}` | Zero-friction `stdio` `uv run` templates with `MCP_ALLOWED_ROOT` placeholders | `test_container_and_ci_security.py` |
| `[REQ-06]` | `src/domain/services/{sarif_exporter,artifact_sanitizer}.py` | `export_audit_report_to_sarif`, `build_sarif_rule_id`, `compute_sarif_fingerprint`, `normalize_sarif_relative_uri` | `test_sarif_exporter.py`, `test_sarif_and_artifacts_e2e.py` |
| `[REQ-07]` | `src/domain/services/{transparency_generator,artifact_sanitizer}.py` | `generate_model_card_markdown`, `generate_art50_transparency_notice_markdown`, `generate_pr_summary_markdown`, `PR_COMMENT_MARKER`, `escape_markdown_and_html`, `neutralize_github_workflow_commands` | `test_transparency_generators.py`, `test_sarif_and_artifacts_e2e.py` |
| `[REQ-08]` | `src/infrastructure/entrypoints/cli/audit.py`, `src/domain/services/artifact_sanitizer.py` | `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, `--pr-comment-out`, `--fail-on-risk`, `evaluate_risk_gate`, artifact write before exit code `2` | `test_cli_entrypoints.py`, `test_sarif_and_artifacts_e2e.py` |
| `[REQ-09]` | `.github/actions/clausecheck-audit/action.yml`, `.github/workflows/compliance-gate.yml` | SHA-40 pinned actions, `permissions`, `env:` inputs, `upload-sarif` (`if: always()`), idempotent `<!-- clausecheck-compliance-summary -->` upsert | `test_container_and_ci_security.py` |
| `[REQ-10]` | `src/infrastructure/entrypoints/mcp/server.py`, `src/infrastructure/observability/scrubber.py` | `TelemetryPort` (`surface="mcp"`), `clausecheck.mcp.tool` span, `security.mcp.path_denied`, `security.mcp.remote_path_forbidden`, `DefaultTextScrubber` | `test_mcp_server.py`, `test_mcp_server_e2e.py` |
| `[REQ-11]` | `tests/unit/*`, `tests/e2e/test_mcp_server_e2e.py`, `tests/e2e/test_sarif_and_artifacts_e2e.py` | Real `uv run` MCP `stdio` client-server E2E + CLI SARIF/transparency/gate E2E + `ruff`/`mypy`/`bandit`/`pip-audit` | `pytest -v`, `pytest tests/e2e -m e2e -v` |
