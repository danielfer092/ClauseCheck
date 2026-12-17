# Technical Design: Pre-Filter Hardening & Fail-Closed Coverage (`007-prefilter-hardening-and-fail-closed`)

## 1. Architecture Layer Mapping (`ADR-0001`)

All changes strictly preserve ClauseCheck's concentric Hexagonal Architecture: `src/domain/` uses only Python standard library modules (`enum`, `urllib.parse`, `collections.abc`, `typing`) and pure `pydantic`; `src/application/` depends exclusively on `src/domain/` and Python stdlib; `src/infrastructure/` owns all disk I/O, `tokenize`, `ast`, `tomllib`, `yaml.safe_load`, and `json.loads`.

```mermaid
flowchart LR
    INF["Infrastructure\n(scanners/ast_inspector, manifest_parsers,\npython_repository_scanner)"]
    APP["Application\n(RunComplianceAuditUseCase)"]
    DOM["Domain\n(prefilter entities, ports,\nprefilter_evaluator, audit_rules)"]

    INF -->|implements RepositoryScanner,\nInlineArtifactScanner,\nSourceExcerptExtractor| DOM
    INF -->|invokes| APP
    APP -->|depends only on| DOM
```

### Planned File Changes (Zero Edits Until `tasks_approved: true`)

| Layer | File Path | Action | Responsibility |
| :--- | :--- | :--- | :--- |
| **Domain** | `src/domain/entities/prefilter.py` | Modify | Extend `SignalSource` (`PACKAGE_JSON`, `HTTP_ENDPOINT`), extend `ScanWarningCode` (`EXCLUDED_DIR_WITH_CODE`), add `HttpEndpointCall`, add `http_endpoints` to `RepositoryScanSnapshot`. |
| **Domain** | `src/domain/entities/__init__.py` | Modify | Re-export `HttpEndpointCall`. |
| **Domain** | `src/domain/ports/repository_scanner.py` | Modify | Add `@runtime_checkable class SourceExcerptExtractor(Protocol)`. |
| **Domain** | `src/domain/ports/__init__.py` | Modify | Re-export `SourceExcerptExtractor`. |
| **Domain** | `src/domain/services/prefilter_evaluator.py` | Modify | Decouple coverage-warning escalation from `requires_llm_audit`, add `match_http_ai_endpoint()`, evaluate `http_endpoints`, add npm/JS/TS SDK catalogs for `PACKAGE_JSON`. |
| **Domain** | `src/domain/services/audit_rules.py` | Modify | Refactor `build_retrieval_queries()` with deterministic risk severity tiers and `(category, provider_name)` diversity selection before `max_queries` truncation. |
| **Application** | `src/application/use_cases/run_compliance_audit.py` | Modify | Wire optional `SourceExcerptExtractor` (defaulting to `local_scanner` when compatible) for `--force-llm` empty-signal fallback; extend `_extract_inline_excerpts()` for bounded non-Python source/manifest fallback under `--force-llm`. |
| **Infrastructure** | `src/infrastructure/scanners/ast_inspector.py` | Create | `tokenize.open()` PEP 263 reader, bounded fixed-point alias propagation (`MAX_ALIAS_PASSES = 32`), static string constant-folding (`_eval_static_str`), `exec`/`eval`/`getattr`/factory detection, and HTTP Shadow AI URL extraction & sanitization. |
| **Infrastructure** | `src/infrastructure/scanners/manifest_parsers.py` | Create | Monorepo manifest discovery helpers, `pyproject.toml`, `requirements*.txt` with safe recursive `-r`/`--requirement` resolution (disk & inline), `package.json` (`json.loads`), `.env.example`, and `ai-manifest.yaml` aggregation. |
| **Infrastructure** | `src/infrastructure/scanners/python_repository_scanner.py` | Modify | `LocalRepositoryScanner` (implementing `RepositoryScanner` + `SourceExcerptExtractor`), `InMemoryArtifactScanner` (monorepo + `-r` + `package.json` parity), safe directory pruning (`pyvenv.cfg` check & `EXCLUDED_DIR_WITH_CODE` probe), preserve `DEFAULT_EXCLUDED_DIRS`. |
| **Tests** | `tests/unit/test_prefilter_entities.py` | Modify | Verify new enum members, `HttpEndpointCall` URL sanitization validator, and `RepositoryScanSnapshot` defaults. |
| **Tests** | `tests/unit/test_prefilter_evaluator.py` | Modify | Verify unconditional fail-closed coverage escalation (`[REQ-01]`), HTTP endpoint classification, and `package.json` signal classification. |
| **Tests** | `tests/unit/test_audit_rules.py` | Modify | Verify risk-prioritized and category-diverse `build_retrieval_queries()` anti-starvation behavior (`[REQ-05]`). |
| **Tests** | `tests/unit/test_repository_scanner.py` | Modify | Verify PEP 263, `env/` `pyvenv.cfg` vs. `build/` warnings, monorepo `-r` safety, AST obfuscation, HTTP URL extraction, `package.json`, and `extract_fallback_excerpts()`. |
| **Tests** | `tests/unit/test_in_memory_artifact_scanner.py` | Modify | Verify monorepo manifests, `-r` indirection safety, `package.json`, AST obfuscation, and HTTP endpoints inline. |
| **Tests** | `tests/unit/test_run_compliance_audit_use_case.py` | Modify | Verify `--force-llm` excerpt fallback for both `repository_path` and `inline_payload` with zero `.env` leakage. |
| **Tests** | `tests/unit/test_redteam_prefilter_regression.py` | Create | Composite synthetic fixtures modeling `repo_fallos_ocultos_v2` and `repo_evasion_redteam`. |
| **Tests** | `tests/e2e/test_prefilter_hardening_e2e.py` | Create | Per-surface `@pytest.mark.e2e` suites (`clausecheck-prefilter` CLI, `clausecheck-audit --force-llm` CLI, and inline API/use-case surface). |

---

## 2. Domain Models, Value Objects & Pure Domain Services

### 2.1 `src/domain/entities/prefilter.py`

#### Enum Extensions (Backwards-Compatible)
```python
class SignalSource(StrEnum):
    """Static evidence origin within a scanned repository."""

    PYTHON_AST = "PYTHON_AST"
    PYPROJECT_TOML = "PYPROJECT_TOML"
    REQUIREMENTS_TXT = "REQUIREMENTS_TXT"
    PACKAGE_JSON = "PACKAGE_JSON"
    ENV_TEMPLATE = "ENV_TEMPLATE"
    HTTP_ENDPOINT = "HTTP_ENDPOINT"


class ScanWarningCode(StrEnum):
    """Structured warning codes emitted during hardened static repository traversal."""

    SYMLINK_OUTSIDE_ROOT = "SYMLINK_OUTSIDE_ROOT"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    SYNTAX_ERROR = "SYNTAX_ERROR"
    DECODE_ERROR = "DECODE_ERROR"
    MALFORMED_MANIFEST = "MALFORMED_MANIFEST"
    UNSAFE_YAML = "UNSAFE_YAML"
    EXCLUDED_DIR_WITH_CODE = "EXCLUDED_DIR_WITH_CODE"
```

#### `HttpEndpointCall` & `RepositoryScanSnapshot`
```python
from urllib.parse import urlsplit, urlunsplit


class HttpEndpointCall(BaseModel):
    """Sanitized external HTTP endpoint invocation detected via static AST inspection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    client_library: str
    host: str
    sanitized_url: str

    @field_validator("host", mode="before")
    @classmethod
    def _normalize_host(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("host must be a non-empty string.")
        return value.strip().lower()

    @field_validator("sanitized_url", mode="before")
    @classmethod
    def _strip_url_secrets(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("sanitized_url must be a non-empty string.")
        parts = urlsplit(value.strip())
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError("sanitized_url must be an http/https URL with a valid host.")
        netloc = parts.hostname.lower()
        if parts.port is not None:
            netloc = f"{netloc}:{parts.port}"
        path = parts.path or "/"
        return urlunsplit((parts.scheme.lower(), netloc, path, "", ""))
```
- `RepositoryScanSnapshot` adds one backwards-compatible defaulted field:
  ```python
  http_endpoints: list[HttpEndpointCall] = Field(default_factory=list)
  ```
- Existing callers constructing `RepositoryScanSnapshot(...)` without `http_endpoints` remain unaffected.

### 2.2 Pure Domain Service: `src/domain/services/prefilter_evaluator.py`

#### Fail-Closed Coverage Escalation (`[REQ-01]`)
`evaluate_prefilter_snapshot()` moves coverage-warning checks **outside** `if requires_llm_audit:` using a deterministic ordered mapping `_COVERAGE_WARNING_REASONS`:

| `ScanWarningCode` Group | Deterministic Escalation Reason |
| :--- | :--- |
| `{MALFORMED_MANIFEST, UNSAFE_YAML}` | `"Manifest parsing failed or contained unsafe YAML; human review of AI intent is required."` |
| `{DECODE_ERROR}` | `"One or more source or manifest files could not be decoded; static scan coverage is incomplete."` |
| `{FILE_TOO_LARGE}` | `"One or more files exceeded the static scan size limit and were skipped; coverage is incomplete."` |
| `{SYNTAX_ERROR}` | `"One or more Python files failed AST parsing; static scan coverage is incomplete."` |
| `{SYMLINK_OUTSIDE_ROOT}` | `"One or more symlinks resolved outside the repository root and were skipped; coverage is incomplete."` |
| `{EXCLUDED_DIR_WITH_CODE}` | `"One or more excluded directories contained Python source files and were skipped; coverage is incomplete."` |

- Each matching group appends its reason **at most once**, regardless of warning count, guaranteeing deterministic `escalation_reasons` ordering.
- Notice `"Manifest parsing failed..."` preserves the `"manifest"` substring expected by existing unit tests.
- `requires_llm_audit` remains `bool(signals)`:
  - If `signals == []` and any coverage warning exists -> `requires_llm_audit=False`, `needs_human_review=True`, non-empty `escalation_reasons`.
  - If `signals == []` and `warnings == []` -> `requires_llm_audit=False`, `needs_human_review=False`, `escalation_reasons=[]`.
- Missing functional intent escalation (`not has_intended_purpose and readme_non_ws < 40`) stays inside `if requires_llm_audit:`.

#### Curated HTTP Endpoint Matcher (`[REQ-06]`)
Expose `match_http_ai_endpoint(host: str, path: str = "") -> tuple[str, SignalCategory] | None` in `prefilter_evaluator.py` so both infrastructure (filtering discovered URLs) and domain evaluation share a single source of truth:
- **Exact Host Catalog (`_HTTP_HOST_PROVIDER_MAP`):**
  - `api.openai.com` -> `("openai", SignalCategory.GENAI_LLM)`
  - `api.anthropic.com` -> `("anthropic", SignalCategory.GENAI_LLM)`
  - `generativelanguage.googleapis.com` -> `("gemini", SignalCategory.GENAI_LLM)`
  - `api.groq.com` -> `("groq", SignalCategory.GENAI_LLM)`
  - `api.mistral.ai` -> `("mistral", SignalCategory.GENAI_LLM)`
  - `api.cohere.com`, `api.cohere.ai` -> `("cohere", SignalCategory.GENAI_LLM)`
  - `api.deepseek.com` -> `("deepseek", SignalCategory.GENAI_LLM)`
  - `api.replicate.com` -> `("replicate", SignalCategory.GENAI_LLM)`
  - `api-inference.huggingface.co`, `router.huggingface.co` -> `("huggingface", SignalCategory.GENAI_LLM)`
  - `api-us.faceplusplus.com`, `api-cn.faceplusplus.com` -> `("faceplusplus", SignalCategory.BIOMETRICS)`
- **Suffix / Service Pattern Rules:**
  - `host.endswith(".openai.azure.com")` -> `("azure_openai", SignalCategory.GENAI_LLM)`
  - `host.startswith("rekognition.") and host.endswith(".amazonaws.com")` -> `("aws_rekognition", SignalCategory.BIOMETRICS)`
  - `host.endswith(".cognitiveservices.azure.com") and "/face/" in path.lower()` -> `("azure_face", SignalCategory.BIOMETRICS)`
- For each `call` in `snapshot.http_endpoints`, emit:
  - Capability signal (`category=GENAI_LLM` or `BIOMETRICS`, `source=SignalSource.HTTP_ENDPOINT`, `provider_name=provider`, `evidence=f"{call.client_library} -> {call.sanitized_url}"`).
  - If `provider not in approved_providers`, `SHADOW_AI` signal (`source=SignalSource.HTTP_ENDPOINT`, `provider_name=provider`, `evidence=f"Unapproved AI provider HTTP endpoint: {call.sanitized_url}"`).

#### `package.json` JS/TS SDK Catalogs (`[REQ-07]`)
When `dep.source == SignalSource.PACKAGE_JSON`, normalize package names with `_normalize_npm_package(name) -> name.strip().lower()` (preserving `@scope/pkg` and hyphens instead of PEP 503 `_` replacement), matching against:
- `_NPM_PROVIDER_MAP`:
  - `"openai": "openai"`, `"@ai-sdk/openai": "openai"`, `"@langchain/openai": "openai"`
  - `"@anthropic-ai/sdk": "anthropic"`, `"@ai-sdk/anthropic": "anthropic"`, `"@langchain/anthropic": "anthropic"`
  - `"@google/genai": "gemini"`, `"@google/generative-ai": "gemini"`, `"@ai-sdk/google": "gemini"`, `"@langchain/google-genai": "gemini"`
  - `"groq-sdk": "groq"`, `"@mistralai/mistralai": "mistral"`, `"cohere-ai": "cohere"`, `"replicate": "replicate"`, `"@huggingface/inference": "huggingface"`
- `_NPM_CAPABILITY_MAP`:
  - `BIOMETRICS`: `"face-api.js"`, `"@vladmandic/face-api"`, `"@mediapipe/face_detection"`
  - `COMPUTER_VISION`: `"@mediapipe/tasks-vision"`, `"@techstark/opencv-js"`
  - `ML_SCORING`: `"@tensorflow/tfjs"`, `"@tensorflow/tfjs-node"`, `"onnxruntime-node"`

### 2.3 Pure Domain Service: `src/domain/services/audit_rules.py` (`[REQ-05]`)

Refactor `build_retrieval_queries(assessment, *, max_queries=5, force_llm_audit=False)` with deterministic risk prioritization and bucket diversity:

```python
_SIGNAL_CATEGORY_PRIORITY: Final[dict[SignalCategory, int]] = {
    SignalCategory.SHADOW_AI: 0,
    SignalCategory.BIOMETRICS: 1,
    SignalCategory.DYNAMIC_IMPORT: 2,
    SignalCategory.COMPUTER_VISION: 3,
    SignalCategory.ML_SCORING: 4,
    SignalCategory.GENAI_LLM: 5,
}

_TAG_PRIORITY: Final[dict[str, int]] = {
    "internal_shadow_ai": 0,
    "eu_ai_act_prohibited_biometrics": 1,
    "gdpr_biometric_art_9": 2,
    "dynamic_import_obfuscation": 3,
    "eu_ai_act_annex_iii": 4,
    "gdpr_automated_decision": 5,
    "eu_ai_act_transparency": 6,
    "internal_genai_usage": 7,
}
```

Selection algorithm:
1. Sort `assessment.signals` deterministically by key:
   `(_SIGNAL_CATEGORY_PRIORITY.get(sig.category, 99), sig.source_file, sig.line_number or 0, sig.provider_name or "", sig.evidence)`
2. **Pass 1 (Category-Diverse Representatives):** Iterate through sorted signals; emit the first representative for each unseen `(sig.category, sig.provider_name)` bucket until `len(queries) == max_queries` or all distinct buckets are covered.
3. **Pass 2 (Remaining Ranked Signals):** Iterate through remaining sorted signals not yet emitted until `len(queries) == max_queries`.
4. **Pass 3 (Prioritized Tags):** Sort `assessment.candidate_regulatory_tags` by `(_TAG_PRIORITY.get(tag, 99), tag)` and add until `len(queries) == max_queries`.
5. **Pass 4 (Empty-Signal Fallback):** If `not queries and (assessment.requires_llm_audit or force_llm_audit)`, add the baseline regulatory query.

---

## 3. Ports (Interfaces) & Application Use Case

### 3.1 `src/domain/ports/repository_scanner.py`

Add a dedicated `Protocol` without modifying existing `RepositoryScanner` or `InlineArtifactScanner` signatures (preserving backwards compatibility with existing fakes and mocks):

```python
@runtime_checkable
class SourceExcerptExtractor(Protocol):
    """Asynchronous bounded local source excerpt reader for --force-llm fallback audits."""

    async def extract_fallback_excerpts(
        self,
        repository_path: str,
        *,
        max_files: int = 15,
        max_chars_per_file: int = 4_000,
        max_total_chars: int = 12_000,
    ) -> list[tuple[str, str]]:
        """Extract prioritized, bounded, secret-free source excerpts for LLM inspection."""
        ...
```

### 3.2 `src/application/use_cases/run_compliance_audit.py` (`[REQ-07]`)

- Add `_MAX_TOTAL_EXCERPT_CHARS = 12_000` (aligned with `PromptGuardrail.build_guardrailed_payload(..., max_code_chars=12_000)`).
- Extend `RunComplianceAuditUseCase.__init__`:
  ```python
  def __init__(
      self,
      *,
      audit_engine: AuditEngine,
      local_scanner: RepositoryScanner | None = None,
      inline_scanner: InlineArtifactScanner | None = None,
      excerpt_extractor: SourceExcerptExtractor | None = None,
  ) -> None:
      self._audit_engine = audit_engine
      self._local_scanner = local_scanner
      self._inline_scanner = inline_scanner
      if excerpt_extractor is not None:
          self._excerpt_extractor: SourceExcerptExtractor | None = excerpt_extractor
      elif isinstance(local_scanner, SourceExcerptExtractor):
          self._excerpt_extractor = local_scanner
      else:
          self._excerpt_extractor = None
  ```
- **Local `repository_path` branch:**
  - Scan via `self._local_scanner.scan(request.repository_path)` and run `evaluate_prefilter_snapshot()`.
  - If `request.force_llm_audit and not assessment.signals and self._excerpt_extractor is not None`:
    call `await self._excerpt_extractor.extract_fallback_excerpts(request.repository_path, max_files=_MAX_EXCERPT_FILES, max_chars_per_file=_MAX_EXCERPT_CHARS_PER_FILE, max_total_chars=_MAX_TOTAL_EXCERPT_CHARS)` and pass the returned tuples as `code_excerpts`.
- **Inline `inline_payload` branch:**
  - Update `_extract_inline_excerpts(payload, *, include_fallback_sources: bool = False)`:
    - Always prioritize `.py` artifacts first (sorted by `artifact.path`), enforcing `_MAX_EXCERPT_FILES`, `_MAX_EXCERPT_CHARS_PER_FILE`, and `_MAX_TOTAL_EXCERPT_CHARS`.
    - When `include_fallback_sources` is `True` (`request.force_llm_audit and not assessment.signals`) and excerpt budget remains, include sorted non-`.py` fallback source/manifest artifacts (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `package.json`, `pyproject.toml`, `requirements*.txt`), excluding `.env*` files.
- **OWASP LLM01 Isolation (`ADR-0005`):** Both paths pass `code_excerpts` into `AuditEngine.run_audit(...)` -> `LangGraphAuditEngine._apply_owasp_guardrail()` -> `build_guardrailed_payload(..., max_code_chars=12_000)`, which strips control chars, neutralizes closing breakout tags (`</scanned_code_...>`), and wraps everything inside `<scanned_code_{nonce}>...</scanned_code_{nonce}>`.

---

## 4. Infrastructure Adapters & External Contracts

### 4.1 `src/infrastructure/scanners/ast_inspector.py` (`[REQ-02]`, `[REQ-06]`)

1. **PEP 263 Decoding (`inspect_python_file`):**
   - Caller checks `max_file_bytes` first.
   - Opens with `with tokenize.open(file_path) as handle: source = handle.read()`.
   - Catches `(UnicodeDecodeError, LookupError, SyntaxError, OSError)` and emits `ScanWarning(code=ScanWarningCode.DECODE_ERROR, ...)`, returning `False` cleanly.
   - Delegates parsed text to `inspect_python_source(...)`.

2. **Bounded Static Constant-Folding & Fixed-Point Alias Propagation (`inspect_python_source`):**
   - Constants: `_MAX_ALIAS_PASSES = 32`, `_MAX_FOLD_DEPTH = 6`, `_MAX_FOLD_STR_LEN = 2_048`.
   - `_eval_static_str(expr, const_strs, depth=0) -> str | None`:
     - `ast.Constant` with `isinstance(expr.value, str)` -> return `expr.value`.
     - `ast.Name` -> lookup `const_strs.get(expr.id)`.
     - `ast.BinOp(op=ast.Add)` -> concatenate left & right static strings if total length `<= _MAX_FOLD_STR_LEN`.
     - `ast.JoinedStr` -> concatenate static parts when every `FormattedValue` evaluates to a static string without complex format specs.
     - `ast.Call` on `sep.join(seq)` where `sep` is a static string and `seq` is a `List`/`Tuple` of static strings -> join and return.
   - Fixed-point loop (`for _ in range(_MAX_ALIAS_PASSES):`, breaking immediately when `not added`):
     - Propagate `const_strs: dict[str, str]` across single-target `ast.Assign` / `ast.AnnAssign` where RHS evaluates via `_eval_static_str` (do not overwrite an already-different value to avoid false precision; drop ambiguous reassigned names or keep first static binding conservatively).
     - Propagate `importlib_aliases`, `builtins_aliases`, `getattr_aliases` (`{"getattr", "builtins.getattr"}`), and `dynamic_fn_aliases` (`{"__import__", "import_module", "exec", "eval"}` + module-qualified forms).
     - Track simple local factory functions (`ast.FunctionDef` / `ast.AsyncFunctionDef` whose body contains `ast.Return` of a dynamic target) in `dynamic_factory_fns: set[str]`.
   - **Dynamic Call Detection (`DYNAMIC_IMPORT`):**
     - Direct/aliased calls to `dynamic_fn_aliases` or `*.__import__` / `*.import_module` / `*.exec` / `*.eval`.
     - `getattr(obj, name_expr)` (direct or aliased via `getattr_aliases`) where `_eval_static_str(name_expr, const_strs) in {"__import__", "import_module", "exec", "eval"}`.
     - Immediate call on `getattr(...)`: `ast.Call` whose `func` is a matching `getattr(...)` call -> record one `DynamicImportCall` (avoiding duplicate emission for inner `getattr` + outer call on the same line/expression) and extract `target_arg` from outer `args[0]` when statically resolvable.
     - Factory call `factory_fn()(...)` where `func` is `ast.Call` to `factory_fn in dynamic_factory_fns`.

3. **HTTP Shadow AI Extraction (`_extract_http_endpoints`):**
   - Track HTTP module aliases (`httpx`, `requests`, `urllib.request`, `aiohttp`) and local client/session variables (`Client`, `AsyncClient`, `Session`, `ClientSession` from `Assign`, `AnnAssign`, and `with`/`async with` `withitem.optional_vars`), recording `base_url` when supplied to constructors.
   - Inspect calls matching:
     - Module functions: `httpx.{get,post,put,patch,delete,head,options,request,stream}`, `requests.{get,post,put,patch,delete,head,options,request}`, `urllib.request.urlopen`, `urllib.request.Request`.
     - Client/session methods on tracked handles: `.get()`, `.post()`, `.put()`, `.patch()`, `.delete()`, `.request()`, `.stream()`.
     - Constructor `base_url=...` calls (`httpx.Client(base_url=...)`, `httpx.AsyncClient(base_url=...)`, `aiohttp.ClientSession(base_url=...)`).
   - Resolve `url` / `base_url` argument via `_eval_static_str`; if `url` is a relative path on a tracked client with a known `base_url`, combine with `urljoin` (or use `base_url` host directly).
   - Parse with `urlsplit()`, validate `scheme in {"http", "https"}` and `hostname`, strip credentials/query/fragment (`scheme://host[:port]/path`), check `match_http_ai_endpoint(host, path)` from `domain.services.prefilter_evaluator`, and emit `HttpEndpointCall`.

### 4.2 `src/infrastructure/scanners/manifest_parsers.py` (`[REQ-04]`, `[REQ-07]`)

- **Monorepo File Matchers:**
  - `is_pyproject_name(lower_name)` -> `lower_name == "pyproject.toml"`
  - `is_requirements_name(lower_name)` -> `lower_name == "requirements.txt" or (lower_name.startswith("requirements") and lower_name.endswith(".txt"))`
  - `is_package_json_name(lower_name)` -> `lower_name == "package.json"`
  - `is_manifest_name(lower_name)` -> `lower_name in {"ai-manifest.yaml", "ai-manifest.yml"}`
- **Safe Recursive `-r` / `--requirement` Resolution:**
  - Constants: `MAX_REQUIREMENTS_DEPTH = 8`, `MAX_REQUIREMENTS_FILES = 64`.
  - Match `-r <target>`, `--requirement <target>`, and `--requirement=<target>` (ignoring inline `#` comments).
  - Track `active_stack: set[str]` (current recursion chain) vs. `parsed_files: set[str]` (already completed files, avoiding duplicate dependency parsing on diamond includes).
  - Security & bounding checks before opening any `-r` target:
    - Reject `.env` or non-template `.env.*` filenames -> emit `MALFORMED_MANIFEST`.
    - Reject absolute paths or paths escaping repository root (`SYMLINK_OUTSIDE_ROOT` for escaping symlinks; `MALFORMED_MANIFEST` for lexical `..` traversal or missing target).
    - Enforce `depth > MAX_REQUIREMENTS_DEPTH`, `len(parsed_files) >= MAX_REQUIREMENTS_FILES`, and `target in active_stack` (cycle) -> emit `MALFORMED_MANIFEST`.
    - Enforce `file_size > max_file_bytes` -> emit `FILE_TOO_LARGE`.
  - Supports both disk (`Path` resolved against `root_resolved`) and inline (`posixpath.normpath` lookup in `inline_map: dict[str, str]`).
- **`package.json` Parser:**
  - `parse_package_json_text(text, rel_path, dependencies, warnings)`:
    - Parse via `json.loads(text)`. On `json.JSONDecodeError` or non-`dict` root, append `ScanWarning(code=ScanWarningCode.MALFORMED_MANIFEST, ...)` and return.
    - Iterate `("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")`; for each `dict` section, extract normalized lowercase key names (`raw_key.strip().lower()`) into `DependencyEntry(..., source=SignalSource.PACKAGE_JSON)`.
- **Monorepo `ai-manifest.yaml` Aggregation:**
  - Collect `(rel_path, AiManifestIntent, free_text)` across root and subdirectories sorted deterministically (`""` root first, then lexicographical `rel_path`).
  - Root manifest fields take precedence when present; if no root manifest exists, first non-empty scalar field across sorted subdirectory manifests populates `AiManifestIntent`.
  - For `approved_providers` when caller did not provide `tenant_approved_providers`: root manifest `approved_providers` is authoritative if root exists; if only multiple subdirectory manifests define `approved_providers`, use their intersection (single manifest uses its own list) so one unreviewed subpackage cannot implicitly approve a provider repo-wide.
  - Subdirectory `manifest_free_text` keys are namespaced as `f"{rel_path}:{field_name}"` inside `UntrustedContext.manifest_free_text` (root keeps unprefixed `field_name` for backwards compatibility).

### 4.3 `src/infrastructure/scanners/python_repository_scanner.py` (`[REQ-03]`, `[REQ-04]`, `[REQ-07]`)

- **Directory Pruning Policy:**
  - `_ALWAYS_EXCLUDED_DIRS`: `{".git", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".eggs", ".hg", ".svn", ".idea", ".vscode"}` -> pruned silently.
  - `_VIRTUALENV_CANDIDATE_DIRS`: `{"env", "venv", ".venv"}` -> check `_is_escaping_symlink()` first; then check `(candidate_dir / "pyvenv.cfg").is_file()` (and not escaping symlink):
    - If `pyvenv.cfg` exists -> prune silently.
    - If `pyvenv.cfg` is absent -> probe `_dir_contains_python_source(candidate_dir, root_resolved, max_entries=512)`:
      - If Python code is found and `scan_non_venv_env_dirs=True` (default): **do NOT prune** — traverse and scan normally so hidden code in `env/` is inspected.
      - If Python code is found and `scan_non_venv_env_dirs=False`: skip directory and emit `ScanWarning(code=ScanWarningCode.EXCLUDED_DIR_WITH_CODE, ...)`.
      - If no Python code is found: prune silently.
  - `_BUILD_ARTIFACT_DIRS`: `{"build", "dist"}` -> check `_is_escaping_symlink()`, then probe `_dir_contains_python_source(candidate_dir, root_resolved, max_entries=256)` before pruning:
    - If any `.py` or `__init__.py` exists -> prune directory AND emit `ScanWarning(code=ScanWarningCode.EXCLUDED_DIR_WITH_CODE, source_file=rel_dir, message=...)` so `[REQ-01]` forces `needs_human_review=True`.
- **Keep `DEFAULT_EXCLUDED_DIRS`** exported for backwards compatibility with callers/tests.
- **`LocalRepositoryScanner.extract_fallback_excerpts(...)`:**
  - Implements `SourceExcerptExtractor`.
  - Uses the exact same hardened traversal rules (escaping symlink rejection, `pyvenv.cfg` & excluded dir pruning, strict `_is_excluded_env_name` skipping, `max_file_bytes` ceiling).
  - Tier 1 files: `.py` (decoded via `tokenize.open()`, skipping decode/IO errors).
  - Tier 2 files: `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `package.json`, `pyproject.toml`, `requirements*.txt` (decoded via UTF-8 strictly, skipping binary/undecodable files).
  - Deterministic ordering: `(tier, rel_posix_path)`, capped at `max_files`, `max_chars_per_file`, and `max_total_chars`.

### 4.4 Persistence & External API Contracts
- **PostgreSQL / pgvector:** Zero schema or migration changes.
- **JSON / HTTP / MCP / CLI Schemas:** Additive, backwards-compatible extensions only (`SignalSource.PACKAGE_JSON`, `SignalSource.HTTP_ENDPOINT`, `ScanWarningCode.EXCLUDED_DIR_WITH_CODE`, optional `http_endpoints` list defaulting to `[]` on `RepositoryScanSnapshot`).

---

## 5. Red-Team Anti-Regression & E2E Verification Strategy (`[REQ-08]`, `[REQ-09]`)

1. **Unit & Regression Tests:**
   - `tests/unit/test_redteam_prefilter_regression.py` constructs self-contained temporary/inline repositories replicating every actionable gap from `repo_fallos_ocultos_v2` (PEP 263 `latin-1`, oversized `>1 MiB` file, `DECODE_ERROR` with `signals == []`, non-venv `env/` package + `build/` hidden code, monorepo `services/hr/` + `-r reqs/ai_deps.txt` + `-r` traversal/cycle, 5-hop reverse alias chain, `exec`/`eval`/`getattr("__imp"+"ort__")`/factory loader, alphabetical starvation `aa_01..aa_08` + `zz_bio`) and `repo_evasion_redteam` (raw `httpx`/`requests` external LLM endpoints, `package.json` AI/biometric SDKs, `--force-llm` empty-signal excerpt fallback with `.env` secret isolation).
2. **Per-Surface `@pytest.mark.e2e` Suite (`tests/e2e/test_prefilter_hardening_e2e.py`):**
   - **CLI Pre-Filter Surface (`clausecheck-prefilter`):** Subprocess `uv run python -m infrastructure.entrypoints.cli.prefilter` on synthetic `repo_fallos_ocultos_v2` and `repo_evasion_redteam` trees verifying JSON outputs, signals, warnings, `needs_human_review=True`, and zero `.env` / URL query-token leakage in `stdout`/`stderr`.
   - **CLI Audit `--force-llm` Surface (`clausecheck-audit`):** Subprocess and real-stack wiring tests verifying fallback source excerpts enter `<scanned_code_{nonce}>` with breakout tags neutralized and zero secret leakage (using `pytest.skip` only when PostgreSQL or external LLM keys are unavailable, plus deterministic wired-stack E2E tests matching existing `tests/e2e/` patterns).
   - **Inline API / Use-Case Surface:** `RunComplianceAuditUseCase` / FastAPI inline payload tests verifying monorepo `-r`, `package.json`, HTTP endpoints, and `--force-llm` fallback excerpts with `finally` cleanup.
3. **Verification Gates (`sdd-verify`):**
   - `uv run ruff check .`
   - `uv run mypy src`
   - `uv run pytest tests/unit/test_domain_purity.py -v`
   - `uv run bandit -r src -ll`
   - `uv run pip-audit --strict --skip-editable`
   - `uv run pytest -v`
   - `uv run pytest tests/e2e -m e2e -v`

---

## 6. ADR Proposal (`ADR-0009` vs. Amending `ADR-0004`)

Sprint 7 introduces two transversal architectural invariants that affect multiple entrypoints (CLI, HTTP API, MCP server, and CI/CD fail-closed gates):
1. **Unconditional Fail-Closed Coverage Escalation Decoupled from `€0` Short-Circuiting:** Coverage-impairing `ScanWarning` codes unconditionally force `needs_human_review=True` even when `signals == []` and `requires_llm_audit == False`.
2. **Port-Isolated `--force-llm` Source Excerpt Extraction:** Introducing `SourceExcerptExtractor` keeps filesystem traversal strictly inside `src/infrastructure/` while binding fallback source excerpts to `ADR-0005` `<scanned_code_{nonce}>` sandboxing and `.env*` exclusion.

### Options
- **Option A (Recommended): Create `docs/adr/0009-fail-closed-prefilter-coverage-and-excerpt-isolation.md`** (plus index entry in `docs/adr/0000-index.md` and a brief cross-reference in `ADR-0004`). Keeps `ADR-0004`'s original Sprint 2–3 decision immutable while cleanly recording the Sprint 7 security/cost invariants as a first-class ADR.
- **Option B (Lighter Alternative): Append a "Sprint 7 Amendment" section directly to `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md`**, avoiding a new ADR file if you prefer keeping all pre-filter rules consolidated in `ADR-0004`.

*(No ADR file is modified during `sdd-design`; the chosen option will be scheduled in `sdd-tasks` once approved.)*

---

## 7. Traceability Matrix

| Spec ID | Acceptance Criteria | Layer / Module | Key Symbols / Contracts | Planned Verification |
| :--- | :--- | :--- | :--- | :--- |
| `[REQ-01]` | `AC-01` | Domain (`prefilter_evaluator.py`, `prefilter.py`) | `evaluate_prefilter_snapshot()`, `_COVERAGE_WARNING_REASONS`, `ScanWarningCode.EXCLUDED_DIR_WITH_CODE` | `test_prefilter_evaluator.py`, `test_redteam_prefilter_regression.py` |
| `[REQ-02]` | `AC-02` | Infrastructure (`ast_inspector.py`) | `inspect_python_file()` via `tokenize.open()`, `DECODE_ERROR` handling | `test_repository_scanner.py`, `test_redteam_prefilter_regression.py` |
| `[REQ-03]` | `AC-03` | Infrastructure (`python_repository_scanner.py`) | `pyvenv.cfg` check on `env`/`venv`/`.venv`, `_dir_contains_python_source()`, `EXCLUDED_DIR_WITH_CODE` | `test_repository_scanner.py`, `test_prefilter_hardening_e2e.py` |
| `[REQ-04]` | `AC-04` | Infrastructure (`manifest_parsers.py`, `python_repository_scanner.py`) | Monorepo manifest discovery, `MAX_REQUIREMENTS_DEPTH=8`, cycle/traversal/`.env*` checks, `aggregate_ai_manifests()` | `test_repository_scanner.py`, `test_in_memory_artifact_scanner.py` |
| `[REQ-05]` | `AC-05` | Domain (`audit_rules.py`) | `build_retrieval_queries()`, `_SIGNAL_CATEGORY_PRIORITY`, `(category, provider_name)` diversity pass | `test_audit_rules.py`, `test_redteam_prefilter_regression.py` |
| `[REQ-06]` | `AC-06`, `AC-07` | Domain (`prefilter.py`, `prefilter_evaluator.py`), Infrastructure (`ast_inspector.py`) | `MAX_ALIAS_PASSES=32`, `_eval_static_str()`, `exec`/`eval`/`getattr`/factory detection, `HttpEndpointCall`, `match_http_ai_endpoint()` | `test_repository_scanner.py`, `test_in_memory_artifact_scanner.py`, `test_prefilter_evaluator.py` |
| `[REQ-07]` | `AC-08`, `AC-09` | Domain (`ports/repository_scanner.py`, `prefilter.py`, `prefilter_evaluator.py`), Application (`run_compliance_audit.py`), Infrastructure (`manifest_parsers.py`, `python_repository_scanner.py`) | `SourceExcerptExtractor`, `extract_fallback_excerpts()`, `_extract_inline_excerpts()`, `parse_package_json_text()`, `SignalSource.PACKAGE_JSON` | `test_run_compliance_audit_use_case.py`, `test_repository_scanner.py`, `test_prefilter_hardening_e2e.py` |
| `[REQ-08]` | `AC-10` | Tests (`tests/unit/`, `tests/e2e/`) | Composite `repo_fallos_ocultos_v2` & `repo_evasion_redteam` fixtures across CLI & inline surfaces | `test_redteam_prefilter_regression.py`, `test_prefilter_hardening_e2e.py` |
| `[REQ-09]` | `AC-10` | All (`src/`, `tests/`) | `ADR-0001` AST purity, zero unsafe primitives, `ruff`, `mypy`, `bandit`, `pip-audit`, `pytest`, `pytest -m e2e` | `test_domain_purity.py` + full verification gates |
