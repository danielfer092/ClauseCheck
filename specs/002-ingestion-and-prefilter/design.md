# Technical Design: Legal Ingestion & Deterministic Pre-Filter (`002-ingestion-and-prefilter`)

## Binding Architectural Constraints
This design conforms strictly to:
- `specs/002-ingestion-and-prefilter/spec.md` (`[REQ-01]`–`[REQ-11]`)
- `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal boundaries & AST-enforced domain purity — zero I/O, `os`, `sys`, `pathlib`, `yaml`, `httpx`, or SDK imports in `src/domain/`)
- `docs/adr/0002-postgresql-pgvector-hybrid-rrf-and-tenant-isolation.md` (PostgreSQL + `pgvector` CTE tenant/temporal filtering & exact cross-reference resolution)
- `docs/adr/0003-fixed-768-embedding-dimensionality-and-canonical-refs.md` (Fixed 768-dim embeddings via `output_dimensionality=768` + `tenacity`, pure domain canonicalization of `article_ref`/`cross_references`)
- `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-cost static AST pre-filter, `.env` exclusion, symlink hardening, `needs_human_review`, and `untrusted_context` segregation)

> **ADR Assessment:** All transversal architectural decisions for Sprint 2 are already captured by `ADR-0001` through `ADR-0004`. Adding nullable `source_document` and `section_path` provenance columns to `normative_chunks` is a backward-compatible schema refinement and does not require a new ADR.

---

## 1. Architecture Layer Mapping

### Modified Files (Sprint 2 Implementation)
| Layer / Area | Path | Responsibility / Change |
| :--- | :--- | :--- |
| Config / Deps | `pyproject.toml` | Add `pyyaml>=6.0.2` and `httpx>=0.27.0` to runtime dependencies; add `types-PyYAML>=6.0.12` to `dev` optional dependencies. |
| Persistence DDL | `scripts/init-db.sql` | Add nullable `source_document TEXT NULL` and `section_path TEXT NULL` columns to `normative_chunks` plus idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` statements for existing databases. |
| Domain | `src/domain/exceptions.py` | Add `LegalDocumentParseError`, `EmbeddingProviderError`, `RepositoryScanError`. |
| Domain | `src/domain/entities/normative_chunk.py` | Add optional provenance fields `source_document: str | None = None` and `section_path: str | None = None`; integrate pure `canonicalize_article_ref` & `canonicalize_cross_references` (including self-reference removal). |
| Domain Service | `src/domain/services/citation_verifier.py` | Reuse `canonicalize_article_ref` inside `verify_finding_citation()` so citation verification matches canonical `article_ref` / `violated_clause_ref` deterministically across the domain (including lettered sub-clauses like `Art. 5(1)(a)`). |
| Domain | `src/domain/entities/__init__.py` | Re-export new legal document and pre-filter domain models (`ParsedClauseDraft`, `ParsedLegalDocument`, `PrefilterSignal`, `PrefilterAssessment`, etc.). |
| Domain | `src/domain/ports/__init__.py` | Re-export `EmbeddingProvider`, `LegalDocumentParser`, and `RepositoryScanner`. |
| Domain | `src/domain/services/__init__.py` | Re-export `canonicalize_article_ref`, `canonicalize_cross_references`, `extract_inline_references`, and `evaluate_prefilter_snapshot`. |
| Infrastructure | `src/infrastructure/config.py` | Add `EmbeddingSettings(BaseSettings)` alongside `PersistenceSettings` (provider selection, `GOOGLE_API_KEY`, `EMBEDDING_MODEL`, fixed `EMBEDDING_DIMENSION=768`, `OLLAMA_BASE_URL`, batch size, retries). |
| Infrastructure | `src/infrastructure/persistence/postgres/models.py` | Map `source_document` and `section_path` in `NormativeChunkModel`, `from_domain()`, and `to_domain()`. |
| Infrastructure | `src/infrastructure/persistence/postgres/normative_repository.py` | Persist/update `source_document` and `section_path` in `upsert_chunks()`; canonicalize `article_refs` in `find_by_article_refs()` prior to SQL query execution. |
| Tests | `tests/unit/test_domain_purity.py` | Expand `FORBIDDEN_DOMAIN_IMPORTS` with `sys`, `subprocess`, `pathlib`, `yaml`, `httpx`, `tenacity`, `shutil` to enforce `ADR-0001` strictly. |

### New Files (Sprint 2 Implementation)
| Layer / Area | Path | Responsibility |
| :--- | :--- | :--- |
| Domain Service | `src/domain/services/reference_canonicalizer.py` | Pure deterministic normalization of `article_ref` (including multi-level lettered sub-clauses such as `Art. 5(1)(a)`), `cross_references`, and inline legal citation extraction. |
| Domain Entities | `src/domain/entities/legal_document.py` | Immutable `ParsedClauseDraft` and `ParsedLegalDocument` models preserving document and section provenance. |
| Domain Entities | `src/domain/entities/prefilter.py` | Immutable domain value objects strictly separated from `AuditFinding`: scan snapshots, warnings, `UntrustedContext`, `PrefilterSignal`, and `PrefilterAssessment`. |
| Domain Service | `src/domain/services/prefilter_evaluator.py` | Pure `€0` rule engine evaluating high-risk capabilities, Shadow AI allowlists, dynamic imports, `requires_llm_audit`, and `needs_human_review` into a `PrefilterAssessment`. |
| Domain Port | `src/domain/ports/embedding_provider.py` | Async `EmbeddingProvider` protocol (`embed_texts`, `embed_query`). |
| Domain Port | `src/domain/ports/legal_document_parser.py` | Async `LegalDocumentParser` protocol (`parse_source`). |
| Domain Port | `src/domain/ports/repository_scanner.py` | Async `RepositoryScanner` protocol (`scan`). |
| Application | `src/application/dtos/__init__.py` | Application DTO package exports. |
| Application | `src/application/dtos/ingestion.py` | `IngestLegalDocumentsRequest`, `IngestLegalDocumentsResult`, and `RunPrefilterScanRequest` DTOs. |
| Application | `src/application/use_cases/__init__.py` | Application use case package exports. |
| Application | `src/application/use_cases/ingest_legal_documents.py` | `IngestLegalDocumentsUseCase` orchestrating parse -> tenant validation -> embedding -> idempotent upsert. |
| Application | `src/application/use_cases/run_prefilter_scan.py` | `RunPrefilterScanUseCase` orchestrating static scan -> pure domain evaluation (`PrefilterAssessment`). |
| Infrastructure | `src/infrastructure/ingestion/__init__.py` | Legal ingestion adapter exports. |
| Infrastructure | `src/infrastructure/ingestion/yaml_legal_parser.py` | `YamlLegalDocumentParser` implementing `LegalDocumentParser` via `yaml.safe_load`. |
| Infrastructure | `src/infrastructure/llm/gemini_embeddings.py` | `GeminiEmbeddingProvider` (`output_dimensionality=768`, batching, `tenacity` retries, strict 768-dim validation). |
| Infrastructure | `src/infrastructure/llm/ollama_embeddings.py` | `OllamaEmbeddingProvider` (local 768-dim HTTP adapter via `httpx.AsyncClient` + `tenacity` + strict 768-dim validation). |
| Infrastructure | `src/infrastructure/llm/factory.py` | `create_embedding_provider(settings: EmbeddingSettings) -> EmbeddingProvider`. |
| Infrastructure | `src/infrastructure/scanners/python_repository_scanner.py` | `LocalRepositoryScanner` implementing `RepositoryScanner` (hardened traversal, directory exclusion, AST-only analysis, manifests, `.env.example` key-only, `yaml.safe_load`, `untrusted_context`). |
| Infrastructure CLI | `src/infrastructure/entrypoints/cli/ingest.py` | Thin CLI entrypoint for public/tenant legal corpus ingestion. |
| Infrastructure CLI | `src/infrastructure/entrypoints/cli/prefilter.py` | Thin CLI entrypoint for zero-cost repository pre-filter JSON assessment. |
| Seed Corpus | `data/legal_corpus/public/eu_ai_act_2024_1689.yaml` | Curated EU AI Act (2024/1689) clauses across 6-, 12-, 24-, and 36-month staggered validity waves. |
| Seed Corpus | `data/legal_corpus/public/gdpr_2016_679.yaml` | Curated GDPR (2016/679) clauses (`valid_from: 2018-05-25`). |
| Seed Corpus | `data/legal_corpus/public/aepd_ai_guidelines.yaml` | Curated AEPD AI/GDPR guidance clauses (`hierarchy_level: 3`). |
| Seed Corpus | `data/legal_corpus/templates/internal_ai_policy_sample.yaml` | Simulated internal corporate AI policy (`hierarchy_level: 4`) including superseded versioned clause (`valid_until`). |

---

## 2. Domain Models, Value Objects & Pure Services

### 2.1 Domain Exceptions (`src/domain/exceptions.py`)
```python
class LegalDocumentParseError(DomainError):
    """Raised when a structured legal source document is malformed or violates schema rules."""


class EmbeddingProviderError(DomainError):
    """Raised when embedding generation fails due to missing config or upstream provider errors."""


class RepositoryScanError(DomainError):
    """Raised when a target repository root is invalid or inaccessible for scanning."""
```

### 2.2 Canonical Reference Service & `CitationVerifier` Coherence (`src/domain/services/reference_canonicalizer.py` & `citation_verifier.py`)
Pure Python (`re`, `collections.abc`) — zero I/O:
```python
def canonicalize_article_ref(raw_ref: str) -> str: ...
def canonicalize_cross_references(
    raw_refs: Sequence[str],
    *,
    self_ref: str | None = None,
) -> list[str]: ...
def extract_inline_references(
    text: str,
    *,
    self_ref: str | None = None,
) -> list[str]: ...
```
- **Normalization rules (`canonicalize_article_ref`):**
  1. Reject non-string or blank/whitespace-only inputs with `InvalidNormativeChunkError`.
  2. Collapse internal whitespace to single spaces.
  3. Match case-insensitive multilingual prefixes (accent-insensitive for `Artículo`/`Sección`/`Cláusula`):
     - **Articles (with arbitrary nested numeric & lettered sub-clauses):**
       Prefix `^(?:article|art\.?|art[ií]culo)\s+(\d+[a-z]?)((?:\s*(?:\([a-z0-9]+\)|\.[a-z0-9]+))*)$`
       - Base article number preserves lowercase letter suffix if present (e.g., `52a`).
       - Each sub-clause token (`(<tok>)` or `.<tok>`) is lowercased and formatted as `(<tok>)` without internal spaces:
         - `"Article 6"`, `"Art. 6"`, `"Artículo 6"` -> `"Art. 6"`
         - `"Art. 6.1"`, `"Article 6 (1)"` -> `"Art. 6(1)"`
         - `"Article 5(1)(a)"`, `"Art. 5.1.a"`, `"Artículo 5 (1) (a)"` -> `"Art. 5(1)(a)"`
         - `"Art. 5(1)(a)(i)"`, `"Art. 5.1.a.i"` -> `"Art. 5(1)(a)(i)"`
     - **Annexes:** `^(?:annex|anexo)\s+([ivxlcdm]+|\d+[a-z]?)$` -> `"Annex <UPPER_ID>"` (e.g., `"Annex III"`, `"Annex I"`).
     - **Recitals:** `^(?:recital|considerando)\s+(\d+)$` -> `"Recital <num>"`.
     - **Sections / Clauses:** `^(?:section|secci[oó]n)\s+([0-9]+(?:\.[0-9]+)*[a-z]?)$` -> `"Section <id>"`; `^(?:clause|cl[aá]usula)\s+([0-9]+(?:\.[0-9]+)*[a-z]?)$` -> `"Clause <id>"`.
  4. Any other non-empty policy identifier (e.g., `"POL-01"`) is preserved with collapsed whitespace for backward compatibility.
- **`canonicalize_cross_references`:** Applies `canonicalize_article_ref` to each item, deduplicates preserving first-seen order, and omits entries matching `canonicalize_article_ref(self_ref)` when `self_ref` is provided.
- **`extract_inline_references`:** Scans clause text for multilingual inline references (including multi-level lettered articles like `Art. 5(1)(a)`, `Annex III`, `Recital 42`) and passes matches through `canonicalize_cross_references(..., self_ref=self_ref)`.
- **`CitationVerifier` coherence (`src/domain/services/citation_verifier.py`):**
  `verify_finding_citation(finding, retrieved_chunks)` compares `canonicalize_article_ref(chunk.article_ref) == canonicalize_article_ref(finding.violated_clause_ref)` alongside exact `chunk.id == finding.chunk_id` and `chunk.valid_from == finding.version_date`, ensuring consistent canonical citation matching across Sprint 1 and Sprint 2+ without breaking existing tests.

### 2.3 Updated `NormativeChunk` (`src/domain/entities/normative_chunk.py`)
Extend `NormativeChunk` with two optional provenance fields (100% backward-compatible with Sprint 1):
```python
class NormativeChunk(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    tenant_id: str
    source_type: SourceType
    hierarchy_level: HierarchyLevel
    norm_name: str
    article_ref: str                     # validated & canonicalized via canonicalize_article_ref
    valid_from: date
    valid_until: date | None = None
    cross_references: list[str] = Field(default_factory=list)  # canonicalized, deduplicated, no self_ref
    source_document: str | None = None   # document origin identifier / relative corpus path
    section_path: str | None = None      # hierarchical section/chapter heading path
    content: str
    embedding: list[float] | None = None
```
- **Validators added/updated:**
  - `article_ref`: validated and normalized via `canonicalize_article_ref`.
  - `cross_references`: validated and normalized via `canonicalize_cross_references`; inside `_validate_cross_field_invariants`, strips any entry equal to `self.article_ref`.
  - `source_document`, `section_path`: when not `None`, must be non-empty stripped strings; otherwise raise `InvalidNormativeChunkError`.

### 2.4 Parsed Legal Document Models (`src/domain/entities/legal_document.py`)
```python
class ParsedClauseDraft(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    article_ref: str                      # canonicalized via canonicalize_article_ref
    content: str                          # stripped non-empty
    valid_from: date
    valid_until: date | None = None       # validated >= valid_from
    cross_references: list[str] = Field(default_factory=list)
    section_path: str | None = None       # preserved structural heading (e.g. "Chapter II > Prohibited AI Practices")


class ParsedLegalDocument(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source_document: str                  # non-empty document provenance identifier / relative path
    norm_name: str                        # non-empty
    source_type: SourceType
    hierarchy_level: HierarchyLevel       # validated against source_type (1..3 public, 4 internal)
    default_valid_from: date
    default_valid_until: date | None = None
    clauses: list[ParsedClauseDraft]      # non-empty; unique (article_ref, valid_from) per document
```
- `@model_validator(mode="after")` enforces:
  - `len(self.clauses) >= 1` (empty documents raise `LegalDocumentParseError`).
  - No duplicate `(clause.article_ref, clause.valid_from)` within the same document (raises `LegalDocumentParseError`).
  - `source_type` / `hierarchy_level` compatibility (`public_law` -> `1..3`, `internal_policy` -> `4`).

### 2.5 Dedicated Pre-Filter Domain Models (`src/domain/entities/prefilter.py`)
> **Separation from `AuditFinding` (Invariant):** `PrefilterSignal` and `PrefilterAssessment` are dedicated static-triage domain types completely decoupled from `AuditFinding`. `AuditFinding` (`src/domain/entities/audit_finding.py`) is reserved exclusively for compliance findings backed by retrieved and verified `NormativeChunk` records (`chunk_id` + canonical `article_ref` + `version_date`). The pre-filter NEVER instantiates or fabricates `AuditFinding` objects.

```python
class SignalCategory(StrEnum):
    BIOMETRICS = "BIOMETRICS"
    COMPUTER_VISION = "COMPUTER_VISION"
    ML_SCORING = "ML_SCORING"
    GENAI_LLM = "GENAI_LLM"
    SHADOW_AI = "SHADOW_AI"
    DYNAMIC_IMPORT = "DYNAMIC_IMPORT"


class SignalSource(StrEnum):
    PYTHON_AST = "PYTHON_AST"
    PYPROJECT_TOML = "PYPROJECT_TOML"
    REQUIREMENTS_TXT = "REQUIREMENTS_TXT"
    ENV_TEMPLATE = "ENV_TEMPLATE"


class ScanWarningCode(StrEnum):
    SYMLINK_OUTSIDE_ROOT = "SYMLINK_OUTSIDE_ROOT"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    SYNTAX_ERROR = "SYNTAX_ERROR"
    DECODE_ERROR = "DECODE_ERROR"
    MALFORMED_MANIFEST = "MALFORMED_MANIFEST"
    UNSAFE_YAML = "UNSAFE_YAML"


class ExtractedImport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    line_number: int = Field(ge=1)
    module_name: str
    imported_names: list[str] = Field(default_factory=list)


class DynamicImportCall(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    line_number: int = Field(ge=1)
    call_expression: str
    target_arg: str | None = None


class SdkCallPattern(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    line_number: int = Field(ge=1)
    symbol: str
    evidence: str


class DependencyEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    package_name: str                     # PEP 503 normalized lowercase
    source: SignalSource


class EnvKeyEntry(BaseModel):
    """Stores ONLY environment template variable key names — never values."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    line_number: int = Field(ge=1)
    key_name: str


class ScanWarning(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    code: ScanWarningCode
    source_file: str
    message: str
    line_number: int | None = Field(default=None, ge=1)


class AiManifestIntent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    system_name: str | None = None
    intended_purpose: str | None = None
    domain: str | None = None
    deployment_context: str | None = None
    human_oversight: str | None = None
    data_categories: list[str] = Field(default_factory=list)
    approved_providers: list[str] = Field(default_factory=list)
    target_jurisdiction: str | None = None


class DocstringEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_file: str
    text: str


class UntrustedContext(BaseModel):
    """Segregated container for untrusted free-text repository documentation (ADR-0004)."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    readme_excerpt: str | None = None
    manifest_free_text: dict[str, str] = Field(default_factory=dict)
    module_docstrings: list[DocstringEntry] = Field(default_factory=list)


class RepositoryScanSnapshot(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    repository_root_name: str
    scanned_python_files: int = Field(ge=0)
    imports: list[ExtractedImport] = Field(default_factory=list)
    dynamic_imports: list[DynamicImportCall] = Field(default_factory=list)
    sdk_calls: list[SdkCallPattern] = Field(default_factory=list)
    dependencies: list[DependencyEntry] = Field(default_factory=list)
    env_keys: list[EnvKeyEntry] = Field(default_factory=list)
    manifest_intent: AiManifestIntent | None = None
    warnings: list[ScanWarning] = Field(default_factory=list)
    untrusted_context: UntrustedContext = Field(default_factory=UntrustedContext)


class PrefilterSignal(BaseModel):
    """Deterministic static evidence signal emitted prior to LLM compliance auditing."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    category: SignalCategory
    source: SignalSource
    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    evidence: str
    provider_name: str | None = None
    regulatory_tags: list[str] = Field(default_factory=list)


class PrefilterAssessment(BaseModel):
    """Zero-cost deterministic triage outcome decoupled from NormativeChunk-backed AuditFinding."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    repository_root_name: str
    scanned_python_files: int = Field(ge=0)
    signals: list[PrefilterSignal] = Field(default_factory=list)
    warnings: list[ScanWarning] = Field(default_factory=list)
    untrusted_context: UntrustedContext = Field(default_factory=UntrustedContext)
    requires_llm_audit: bool
    needs_human_review: bool
    escalation_reasons: list[str] = Field(default_factory=list)
    candidate_regulatory_tags: list[str] = Field(default_factory=list)
```

### 2.6 Pure Pre-Filter Rule Evaluator (`src/domain/services/prefilter_evaluator.py`)
```python
def evaluate_prefilter_snapshot(
    snapshot: RepositoryScanSnapshot,
    *,
    tenant_approved_providers: Sequence[str] | None = None,
) -> PrefilterAssessment: ...
```
- **Deterministic rule tables (pure constants):**
  - `BIOMETRICS`: `face_recognition`, `deepface`, `insightface`, `mediapipe`, `dlib`, `facenet_pytorch`, `fer` -> tags `["eu_ai_act_prohibited_biometrics", "eu_ai_act_annex_iii", "gdpr_biometric_art_9"]`.
  - `COMPUTER_VISION`: `cv2`, `opencv_python`, `opencv_python_headless`, `ultralytics`, `detectron2`, `mmdet` -> tags `["eu_ai_act_annex_iii"]`.
  - `ML_SCORING`: `sklearn`, `scikit_learn`, `xgboost`, `lightgbm`, `catboost`, `torch`, `tensorflow`, `keras`, `transformers`, `spacy` -> tags `["eu_ai_act_annex_iii", "gdpr_automated_decision"]`.
  - `GENAI_LLM` & provider normalization map (AST modules, package names, and `.env.example` key prefixes -> canonical provider slug):
    - `openai` / `langchain_openai` / `OPENAI_API_KEY` -> `"openai"`
    - `anthropic` / `langchain_anthropic` / `ANTHROPIC_API_KEY` -> `"anthropic"`
    - `google.genai` / `google.generativeai` / `langchain_google_genai` / `GOOGLE_API_KEY` / `GEMINI_API_KEY` -> `"gemini"`
    - `groq` / `langchain_groq` / `GROQ_API_KEY` -> `"groq"`
    - `mistralai` / `MISTRAL_API_KEY` -> `"mistral"`
    - `cohere` / `COHERE_API_KEY` -> `"cohere"`
    - `deepseek` / `DEEPSEEK_API_KEY` -> `"deepseek"`
    - `replicate` / `REPLICATE_API_TOKEN` -> `"replicate"`
    - `litellm`, `huggingface_hub` / `HF_TOKEN` -> `"litellm"` / `"huggingface"`
    - `AZURE_OPENAI_API_KEY` -> `"azure_openai"`
- **Effective Approved-Provider Allowlist Precedence (Security Invariant):**
  - If `tenant_approved_providers` is explicitly passed by the caller/tenant policy, it is authoritative (normalized lowercase); a repository's `ai-manifest.yaml` cannot self-approve providers outside the tenant allowlist.
  - Otherwise, if `snapshot.manifest_intent` defines `approved_providers`, use that normalized set.
  - If no allowlist is present (or empty), any detected external AI provider emits `SHADOW_AI` with tag `"internal_shadow_ai"` (alongside `GENAI_LLM` when detected via SDK).
- **Triage & Human Review Escalation Rules:**
  - `requires_llm_audit = len(signals) > 0`.
  - If `len(signals) == 0`: `requires_llm_audit=False`, `needs_human_review=False`, `escalation_reasons=[]`.
  - Set `needs_human_review=True` (with explicit `escalation_reasons`) whenever:
    1. Any `DYNAMIC_IMPORT` signal exists (`"Dynamic import pattern detected; static resolution incomplete"`).
    2. `len(signals) > 0` AND functional intent context is missing/insufficient (`manifest_intent is None` or empty `intended_purpose`) AND (`readme_excerpt` is `None` or shorter than 40 non-whitespace characters).
    3. `len(signals) > 0` AND `warnings` contains `MALFORMED_MANIFEST` or `UNSAFE_YAML`.
  - Candidate regulatory tags are sorted and deduplicated across all emitted signals (plus `"eu_ai_act_annex_iii"` if `manifest_intent.domain` / `intended_purpose` references Annex III domains such as biometrics, recruitment, credit scoring, education assessment, or law enforcement).

---

## 3. Ports (Domain Interfaces)

### 3.1 `EmbeddingProvider` (`src/domain/ports/embedding_provider.py`)
```python
@runtime_checkable
class EmbeddingProvider(Protocol):
    """Asynchronous provider contract emitting validated 768-dim float embeddings."""

    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Generate one 768-dimensional finite float vector per input text."""
        ...

    async def embed_query(self, text: str) -> list[float]:
        """Generate a single 768-dimensional finite float vector for a search query."""
        ...
```

### 3.2 `LegalDocumentParser` (`src/domain/ports/legal_document_parser.py`)
```python
@runtime_checkable
class LegalDocumentParser(Protocol):
    """Asynchronous parser turning structured regulatory source paths into ParsedLegalDocuments."""

    async def parse_source(self, source_path: str) -> list[ParsedLegalDocument]:
        """Parse a structured legal file or directory into validated ParsedLegalDocument records."""
        ...
```

### 3.3 `RepositoryScanner` (`src/domain/ports/repository_scanner.py`)
```python
@runtime_checkable
class RepositoryScanner(Protocol):
    """Asynchronous zero-cost static scanner for target software repositories."""

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        """Statically inspect Python AST, manifests, .env templates, and intent docs under repository_path."""
        ...
```

### 3.4 Application Use Cases (`src/application/`)
- `IngestLegalDocumentsUseCase`:
  - `__init__(self, parser: LegalDocumentParser, embedding_provider: EmbeddingProvider, repository: NormativeRepository) -> None`
  - `async def execute(self, request: IngestLegalDocumentsRequest) -> IngestLegalDocumentsResult`
  - Preserves `source_document=doc.source_document` and `section_path=clause.section_path` on every `NormativeChunk`.
  - Builds embedding input text `f"{chunk.norm_name} | {chunk.article_ref} | {chunk.section_path or ''}\n{chunk.content}".strip()` so dense retrieval captures document/section hierarchy while keeping `chunk.content` clean.
  - Validates tenant isolation (`public_law` -> `tenant_id="global"`, `internal_policy` -> explicit non-`"global"` `tenant_id`), validates all `NormativeChunk` drafts before calling `embedding_provider.embed_texts()`, validates every returned 768-dim vector via `validate_embedding_vector()`, and persists idempotently via `repository.upsert_chunks()`.
- `RunPrefilterScanUseCase`:
  - `__init__(self, scanner: RepositoryScanner) -> None`
  - `async def execute(self, request: RunPrefilterScanRequest) -> PrefilterAssessment`

---

## 4. Persistence & External Contracts

### 4.1 PostgreSQL Schema Update (`scripts/init-db.sql`)
Add nullable provenance columns preserving full backward compatibility with Sprint 1 data and indexes:
```sql
-- Inside CREATE TABLE IF NOT EXISTS normative_chunks (...):
    source_document TEXT NULL,
    section_path TEXT NULL,

-- Idempotent migration for existing Sprint 1 volumes:
ALTER TABLE normative_chunks
    ADD COLUMN IF NOT EXISTS source_document TEXT NULL;

ALTER TABLE normative_chunks
    ADD COLUMN IF NOT EXISTS section_path TEXT NULL;
```
- `NormativeChunkModel` maps `source_document: Mapped[str | None] = mapped_column(Text, nullable=True)` and `section_path: Mapped[str | None] = mapped_column(Text, nullable=True)`.
- `PostgresNormativeRepository.upsert_chunks()` includes `source_document` and `section_path` in both `values(...)` and `on_conflict_do_update(..., set_={...})`.
- `PostgresNormativeRepository.find_by_article_refs()` canonicalizes each non-empty ref via `canonicalize_article_ref` before building the `IN (...)` predicate.

### 4.2 Structured Legal Corpus YAML Contract (`data/legal_corpus/**/*.yaml`)
Parsed strictly via `yaml.safe_load()`:
```yaml
norm_name: "EU AI Act"
source_type: "public_law"           # public_law | internal_policy
hierarchy_level: 1                  # 1..3 for public_law, 4 for internal_policy
default_valid_from: "2026-08-02"    # ISO-8601 date
default_valid_until: null           # optional ISO-8601 date
clauses:
  - article_ref: "Art. 5(1)(a)"
    section_path: "Chapter II > Prohibited AI Practices"
    valid_from: "2025-02-02"        # optional clause override (6-month wave)
    valid_until: null
    cross_references: []
    content: "..."
  - article_ref: "Art. 6(2)"
    section_path: "Chapter III > Section 1 > Classification of AI Systems as High-Risk"
    valid_from: "2026-08-02"        # 24-month wave
    cross_references: ["Annex III"]
    content: "..."
```
- `YamlLegalDocumentParser` records `source_document` as a normalized POSIX identifier (relative path from repository root when inside workspace, or file basename otherwise) and preserves every clause's `section_path` onto `ParsedClauseDraft` -> `NormativeChunk` -> `normative_chunks`.

### 4.3 Embedding Adapter Configuration (`src/infrastructure/config.py`)
```python
class EmbeddingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    llm_provider: Literal["gemini", "ollama"] = "gemini"
    google_api_key: str | None = None
    embedding_model: str = "gemini-embedding-001"
    embedding_dimension: int = EMBEDDING_DIMENSION
    ollama_base_url: str = "http://localhost:11434"
    embedding_batch_size: int = 50
    embedding_max_retries: int = 3
```
- `GeminiEmbeddingProvider` invokes `GoogleGenerativeAIEmbeddings(model=..., google_api_key=...)` passing `output_dimensionality=768` on every embed call, batches requests up to `embedding_batch_size`, retries transient network/rate-limit errors with `tenacity.AsyncRetrying` (exponential backoff, bounded by `embedding_max_retries`), and validates every returned vector via `validate_embedding_vector()`.
- `OllamaEmbeddingProvider` calls `POST {ollama_base_url}/api/embed` via `httpx.AsyncClient` with `tenacity` retries and validates every returned vector via `validate_embedding_vector()`.

### 4.4 `LocalRepositoryScanner` Traversal & Safety Contract (`src/infrastructure/scanners/python_repository_scanner.py`)
- **Excluded directories (`DEFAULT_EXCLUDED_DIRS`):**
  `frozenset({".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".eggs", "dist", "build", ".hg", ".svn", ".idea", ".vscode"})` — pruned in-place during `os.walk(root, topdown=True, followlinks=False)` so excluded trees are never descended into.
- **Symlink containment:** Every directory and file entry is checked for `is_symlink()` and `resolve().is_relative_to(root_resolved)`; escaping or broken external symlinks are never opened and emit `ScanWarningCode.SYMLINK_OUTSIDE_ROOT`.
- **Environment file allowlist:** Only exact filenames `{".env.example", ".env.template", ".env.sample"}` are inspected for variable key names (`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`); values are discarded immediately and never stored. All other `.env` / `.env.*` files are skipped unread.
- **Size limits:** `max_file_bytes: int = 1_048_576` (1 MiB per file), `max_readme_chars: int = 8_000`.
- **Manifest & YAML safety:** `pyproject.toml` via stdlib `tomllib`; `ai-manifest.yaml`/`ai-manifest.yml` exclusively via `yaml.safe_load()`; `.py` files exclusively via `ast.parse()`.

### 4.5 CLI Contracts (`src/infrastructure/entrypoints/cli/`)
- **Ingestion CLI (`infrastructure.entrypoints.cli.ingest`):**
  - Args: `--source <path>` (required), `--tenant-id <id>` (optional; required for `internal_policy`).
  - Output: JSON serialization of `IngestLegalDocumentsResult` on stdout; non-zero exit code with concise error message on stderr.
- **Pre-Filter CLI (`infrastructure.entrypoints.cli.prefilter`):**
  - Args: `--repo <path>` (required), `--approved-provider <provider>` (repeatable optional).
  - Output: JSON serialization of `PrefilterAssessment` on stdout; non-zero exit code on invalid repo path.

---

## 5. Traceability Matrix

| Spec Req | Target Layer | Exact File(s) & Symbol(s) |
| :--- | :--- | :--- |
| `[REQ-01]` | Domain | `src/domain/services/reference_canonicalizer.py` (`canonicalize_article_ref`, `canonicalize_cross_references`, `extract_inline_references`); `src/domain/entities/normative_chunk.py` (`NormativeChunk`); `src/domain/services/citation_verifier.py` (`verify_finding_citation`) |
| `[REQ-02]` | Domain + Infrastructure | `src/domain/entities/legal_document.py` (`ParsedClauseDraft`, `ParsedLegalDocument`); `src/domain/ports/legal_document_parser.py` (`LegalDocumentParser`); `src/infrastructure/ingestion/yaml_legal_parser.py` (`YamlLegalDocumentParser`) |
| `[REQ-03]` | Data / Corpus | `data/legal_corpus/public/eu_ai_act_2024_1689.yaml`, `gdpr_2016_679.yaml`, `aepd_ai_guidelines.yaml`; `data/legal_corpus/templates/internal_ai_policy_sample.yaml` |
| `[REQ-04]` | Domain + Infrastructure | `src/domain/ports/embedding_provider.py` (`EmbeddingProvider`); `src/infrastructure/config.py` (`EmbeddingSettings`); `src/infrastructure/llm/gemini_embeddings.py` (`GeminiEmbeddingProvider`), `ollama_embeddings.py` (`OllamaEmbeddingProvider`), `factory.py` (`create_embedding_provider`) |
| `[REQ-05]` | Application + Infrastructure | `src/application/dtos/ingestion.py` (`IngestLegalDocumentsRequest`, `IngestLegalDocumentsResult`); `src/application/use_cases/ingest_legal_documents.py` (`IngestLegalDocumentsUseCase`); `src/infrastructure/persistence/postgres/models.py` & `normative_repository.py` (`source_document`, `section_path`, canonical lookup); `scripts/init-db.sql`; `src/infrastructure/entrypoints/cli/ingest.py` |
| `[REQ-06]` | Domain + Infrastructure | `src/domain/ports/repository_scanner.py` (`RepositoryScanner`); `src/domain/entities/prefilter.py` (`ExtractedImport`, `DynamicImportCall`, `SdkCallPattern`, `ScanWarning`); `src/infrastructure/scanners/python_repository_scanner.py` (`LocalRepositoryScanner`, `DEFAULT_EXCLUDED_DIRS`) |
| `[REQ-07]` | Domain + Infrastructure | `src/domain/entities/prefilter.py` (`DependencyEntry`, `EnvKeyEntry`); `src/infrastructure/scanners/python_repository_scanner.py` (`_parse_pyproject`, `_parse_requirements`, `_parse_env_template`, strict `.env` exclusion) |
| `[REQ-08]` | Domain + Infrastructure | `src/domain/entities/prefilter.py` (`AiManifestIntent`, `DocstringEntry`, `UntrustedContext`); `src/infrastructure/scanners/python_repository_scanner.py` (`_parse_ai_manifest` via `yaml.safe_load`, `_read_readme_excerpt`) |
| `[REQ-09]` | Domain | `src/domain/entities/prefilter.py` (`PrefilterSignal`, `PrefilterAssessment`, strictly decoupled from `AuditFinding`); `src/domain/services/prefilter_evaluator.py` (`evaluate_prefilter_snapshot`) |
| `[REQ-10]` | Application + Infrastructure | `src/application/dtos/ingestion.py` (`RunPrefilterScanRequest`); `src/application/use_cases/run_prefilter_scan.py` (`RunPrefilterScanUseCase`); `src/infrastructure/entrypoints/cli/prefilter.py` |
| `[REQ-11]` | Verification / Deps | `pyproject.toml` (`pyyaml`, `httpx`, `types-PyYAML`); `tests/unit/test_domain_purity.py` (`FORBIDDEN_DOMAIN_IMPORTS`) |
