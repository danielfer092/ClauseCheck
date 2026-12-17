# Feature Specification: Pre-Filter Hardening & Fail-Closed Coverage (`007-prefilter-hardening-and-fail-closed`)

## 1. Context & Goal

### Problem Statement
Red-team exercises against ClauseCheck (`repo_fallos_ocultos_v2` and `repo_evasion_redteam`) surfaced seven concrete blind spots and evasion vectors across the zero-cost static repository scanner, pre-filter evaluator, retrieval query builder, and `--force-llm` audit fallback path:

1. **Silent Coverage Failures When `signals == []`:** In `src/domain/services/prefilter_evaluator.py`, coverage-impairing warnings are either ignored (`DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`) or gated inside `if requires_llm_audit:` (`MALFORMED_MANIFEST`, `UNSAFE_YAML`). A repository with unreadable, oversized, or syntactically invalid files—or unsafe/malformed manifests—and zero extracted signals silently returns `requires_llm_audit=False` and `needs_human_review=False`.
2. **UTF-8-Only Python Decoding (Missing PEP 263 Support):** `_inspect_python_file` in `src/infrastructure/scanners/python_repository_scanner.py` forces `encoding="utf-8"`, causing valid Python modules with PEP 263 coding cookies (e.g., `# -*- coding: latin-1 -*-`) to fail with `DECODE_ERROR` and skip AST inspection.
3. **Unverified Pruning of `env/` and Excluded Directories:** `DEFAULT_EXCLUDED_DIRS` unconditionally prunes directories named `env/` (and `build/` / `dist/`) without checking whether `env/` is an actual Python virtual environment (`pyvenv.cfg`) or a first-party Python package (`__init__.py` / `.py`), silently hiding arbitrary code with zero warnings.
4. **Root-Only Manifest Discovery & Ignored `-r` Indirection:** Manifest scanning inspects `pyproject.toml` and `ai-manifest.yaml` only at the repository root, ignores `-r` / `--requirement` includes inside `requirements*.txt`, and misses manifests in monorepo subdirectories (e.g., `services/hr/`).
5. **Alphabetical Signal Starvation in `build_retrieval_queries`:** `build_retrieval_queries` in `src/domain/services/audit_rules.py` stops at `max_queries=5` in scanner traversal order, allowing numerous lower-risk signals in alphabetically early files (`aa_*.py`) to starve critical signals (`SHADOW_AI`, `BIOMETRICS`, `DYNAMIC_IMPORT`) in later files (`zz_*.py`) out of RAG retrieval.
6. **AST Obfuscation Bypasses & Raw HTTP Shadow AI:** Dynamic-import analysis uses a fixed 3-pass alias loop (`for _ in range(3):`) and misses >3-hop reverse-order alias chains, `exec(...)`, `eval(...)`, `getattr(..., "__import__")` (including literal string concatenation), function-returned dynamic loaders, and raw HTTP calls (`httpx`, `requests`, `urllib`, `aiohttp`) targeting external LLM or biometric API endpoints without importing vendor SDKs.
7. **Empty `--force-llm` Code Excerpts & Polyglot `package.json` Blind Spot:** Auditing a local `repository_path` with `--force-llm` when `signals == []` forwards `code_excerpts=[]` to the audit engine, leaving the LLM with only `README.md`; meanwhile, polyglot repositories declaring AI or biometric SDKs in `package.json` emit zero dependency signals.

### Traceability
- **Master Spec:** `specs/000-master-spec.md` — Section 2 (Items 2–4: Zero-Cost Pre-Filter, Agentic Engine & Retrieval, OWASP LLM Guardrails) and Section 3 (Phase 2 boundary deferring full JS/TS/Java AST parsing).
- **Binding ADRs:**
  - `docs/adr/0001-hexagonal-architecture-and-domain-purity.md` (Hexagonal layer boundaries & AST-enforced domain purity).
  - `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` (Zero-cost static scanning, zero target code execution, `.env` exclusion, `needs_human_review`, and `untrusted_context` segregation).
  - `docs/adr/0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md` (Random-nonce XML sandboxing for `<scanned_code_{nonce}>` / `<untrusted_context_{nonce}>` and fail-closed citation grounding).

---

## 2. Scope, Non-Goals & Trade-Offs

### In Scope (Sprint 7)
1. **Fail-Closed Escalation on Incomplete Coverage (`[REQ-01]`):** Unconditional escalation of `needs_human_review=True` on coverage-impairing `ScanWarning` codes outside `if requires_llm_audit:`.
2. **PEP 263 Encoding Support (`[REQ-02]`):** Stdlib `tokenize.open()` Python source decoding with graceful `DECODE_ERROR` handling.
3. **Safe Pruning of `env/` & Excluded Directories (`[REQ-03]`):** `pyvenv.cfg` virtualenv verification for `env/` and explicit coverage warnings when excluded directories hide Python source files.
4. **Monorepo Manifest Discovery & Safe `-r` Indirection (`[REQ-04]`):** Subdirectory discovery for `pyproject.toml`, `ai-manifest.yaml`/`ai-manifest.yml`, and `requirements*.txt` plus path-traversal-safe, cycle-safe `-r` / `--requirement` resolution across both disk and inline scanners.
5. **Risk-Prioritized Retrieval Query Builder (`[REQ-05]`):** Deterministic risk-ranked and category-diverse query selection in `build_retrieval_queries` before truncating to `max_queries`.
6. **Hardened AST Obfuscation & HTTP Shadow AI Detection (`[REQ-06]`):** Bounded fixed-point alias propagation, `exec`/`eval`/`getattr`/factory dynamic-loader detection, and curated HTTP endpoint detection for raw HTTP clients.
7. **Bounded `--force-llm` Source Excerpt Fallback & `package.json` Detection (`[REQ-07]`):** Bounded fallback source excerpt extraction for local `--force-llm` audits and `package.json` dependency parsing for known AI/biometric SDKs.
8. **Red-Team Anti-Regression & E2E Coverage (`[REQ-08]`, `[REQ-09]`):** Self-contained unit, integration, and `@pytest.mark.e2e` regression coverage modeling `repo_fallos_ocultos_v2` and `repo_evasion_redteam`, under strict `ADR-0001` domain purity and AppSec gates.

### Non-Goals (Explicitly Out of Scope)
- **Full TypeScript / JavaScript / Java AST Parsing:** Deferred to Phase 2 post-thesis per `specs/000-master-spec.md` Section 3. Only `package.json` manifest inspection and bounded text excerpt inclusion under `--force-llm` are in scope.
- **Dynamic Execution, Importing, or Symbolic Taint Execution:** Target repository code MUST NEVER be imported, executed, or evaluated at runtime (`ADR-0004`).
- **Live Network / DNS Probing:** The scanner MUST NOT resolve DNS or send outbound HTTP requests to discovered URLs; scanning remains strictly offline and `€0`.
- **Custom Private Reverse-Proxy / Obfuscated Gateway Discovery:** Arbitrary internal/private proxy domains absent from the curated external provider endpoint catalog remain outside static HTTP endpoint matching and rely on `--force-llm` or organizational network controls.
- **Database Schema, Legal Corpus, OAuth2/JWT, or Ragas Changes:** No PostgreSQL schema migrations, normative chunk corpus changes, auth protocol changes, or Ragas suite modifications are included in this sprint.

### Trade-Offs & Residual Risk Boundaries
- **Fail-Closed Human Review vs. `€0` Short-Circuiting:** Escalating `needs_human_review=True` on coverage warnings while keeping `requires_llm_audit=False` when `signals == []` eliminates silent false-clean certifications without incurring unnecessary LLM token costs, at the cost of requiring human triage on repositories with corrupted, oversized, or unparseable files.
- **Bounded Static AST Analysis vs. Undecidable Runtime Obfuscation:** Fixed-point alias propagation and bounded constant folding close practical static evasion vectors in deterministic CPU time without executing code; runtime-encrypted or network-fetched import names remain bounded by `DYNAMIC_IMPORT` flagging and `--force-llm` inspection.
- **Curated External HTTP Endpoint Catalog vs. False Positives:** Matching a curated list of known AI/biometric API hosts keeps static false positives near zero on ordinary REST integrations, while custom reverse proxies require `--force-llm` or tenant-level policies.
- **Virtualenv Marker Verification vs. Build Artifact Noise:** Checking `pyvenv.cfg` before pruning `env/` (and warning when `build/`/`dist/` contain `.py` files) prevents hidden-package evasion without scanning genuine virtual environments.
- **Bounded `--force-llm` Excerpt Budget vs. Full-Repo Context:** Prioritizing and capping fallback source excerpts preserves `PromptGuardrail` character bounds and LLM context/cost limits, meaning very large repositories surface a deterministic prioritized slice rather than every file.
- **`package.json` Manifest Detection vs. Full JS/TS AST:** Captures polyglot AI/biometric SDK adoption using stdlib JSON parsing with zero new parser dependencies, respecting Master Spec Phase 2 boundaries.

---

## 3. Functional Requirements

#### `[REQ-01]` Fail-Closed Escalation of Incomplete Scan Coverage
- `evaluate_prefilter_snapshot()` in `src/domain/services/prefilter_evaluator.py` MUST evaluate coverage-impairing `ScanWarning` records **unconditionally**, outside `if requires_llm_audit:`, including when `signals == []`.
- Presence of any warning with code `DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`, `MALFORMED_MANIFEST`, `UNSAFE_YAML`, or an excluded-directory-with-code warning (`[REQ-03]`) MUST set `needs_human_review=True` and append a distinct, deterministic, human-readable reason to `escalation_reasons`.
- When `signals == []` and coverage warnings are present, `requires_llm_audit` MUST remain `False` so `€0` short-circuiting is preserved while the short-circuited `AuditReport` explicitly surfaces `needs_human_review=True` and `escalation_reasons`.
- Missing functional intent context escalation (`missing ai-manifest.yaml intended_purpose and substantive README.md`) MUST remain gated on `requires_llm_audit == True` so genuinely clean, warning-free, non-AI repositories continue to return `requires_llm_audit=False` and `needs_human_review=False`.

#### `[REQ-02]` PEP 263 Encoding Support in Python File Inspection
- Static inspection of `.py` files on disk MUST use Python's stdlib `tokenize.open()` (never forcing `encoding="utf-8"`) so valid PEP 263 coding cookies (e.g., `# -*- coding: latin-1 -*-`, `iso-8859-1`, `cp1252`) and UTF-8 BOMs decode accurately without executing target code.
- File size bounds (`max_file_bytes`) MUST be checked before opening/reading file contents.
- Invalid or unknown PEP 263 encoding declarations (`LookupError`, `SyntaxError` raised during encoding detection), undecodable byte sequences (`UnicodeDecodeError`), or `OSError` MUST record `ScanWarningCode.DECODE_ERROR` and continue scanning remaining files, cascading into `[REQ-01]` (`needs_human_review=True`).

#### `[REQ-03]` Safe Pruning of `env/` and Excluded Directories
- Standard VCS, cache, and JS dependency directories (`.git`, `__pycache__`, `node_modules`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.tox`, `.eggs`, `.hg`, `.svn`, `.idea`, `.vscode`) MUST remain pruned silently during traversal.
- For candidate virtualenv directory names (`env`, `venv`, `.venv`), after verifying the directory is not an escaping symlink:
  - If a `pyvenv.cfg` marker file exists inside the directory, prune it silently as a virtual environment.
  - If `pyvenv.cfg` is absent AND the directory contains Python source files (`.py` or `__init__.py` directly or within nested subdirectories), the scanner MUST NOT silently prune it; by default it MUST traverse and scan the directory as first-party Python code (or, when explicitly configured to skip, emit a structured coverage warning triggering `[REQ-01]`).
- For build/distribution directories (`build`, `dist`): if skipped by default AND found to contain Python source files (`.py` or `__init__.py`), the scanner MUST emit an explicit structured coverage `ScanWarning` (distinct warning code for excluded directory containing code) so `[REQ-01]` escalates `needs_human_review=True` rather than hiding uninspected code silently.

#### `[REQ-04]` Monorepo Manifest Discovery & Safe `-r` Requirements Indirection
- Both `LocalRepositoryScanner` and `InMemoryArtifactScanner` MUST discover manifests across both repository root and non-excluded subdirectories:
  - `pyproject.toml`
  - `ai-manifest.yaml` and `ai-manifest.yml`
  - `requirements.txt`, `requirements-*.txt`, `requirements_*.txt`, and any `requirements*.txt` file.
- Requirement files MUST resolve recursive include directives (`-r <path>`, `--requirement <path>`, `--requirement=<path>`), including custom filenames referenced via `-r` (e.g., `reqs/ai_deps.txt`), under strict containment rules:
  - Resolve relative targets relative to the declaring requirements file's parent directory.
  - Reject absolute paths outside root, parent traversal (`..`) escaping repository root, escaping symlinks, and `.env*` secret filenames; emit a structured `ScanWarning` (`SYMLINK_OUTSIDE_ROOT` or `MALFORMED_MANIFEST`) and never open files outside root.
  - Track canonical visited targets to break include cycles deterministically, enforce bounded recursion depth (e.g., max depth `8`) and bounded file count, and emit a structured `ScanWarning` on cycles, missing targets, or exceeded limits.
  - Enforce `max_file_bytes` on every included requirements file.
- For monorepos containing multiple `ai-manifest.yaml` / `ai-manifest.yml` files:
  - Parse every manifest exclusively via `yaml.safe_load()` (recording `UNSAFE_YAML` or `MALFORMED_MANIFEST` on invalid/unsafe content).
  - Aggregate intent deterministically (root manifest takes precedence for top-level intent metadata when present, while subdirectory manifests contribute namespaced entries to `untrusted_context.manifest_free_text`).
  - Subdirectory `ai-manifest.yaml` `approved_providers` MUST NOT override or widen an explicit caller-supplied `tenant_approved_providers` allowlist.

#### `[REQ-05]` Risk-Prioritized Retrieval Query Construction (Anti-Starvation)
- `build_retrieval_queries(assessment, *, max_queries=5, force_llm_audit=False)` in `src/domain/services/audit_rules.py` MUST prioritize signals by deterministic regulatory/security risk before truncating to `max_queries`, eliminating alphabetical filename starvation.
- Signals MUST be ranked using an explicit deterministic severity tier:
  1. `SHADOW_AI`
  2. `BIOMETRICS`
  3. `DYNAMIC_IMPORT`
  4. `COMPUTER_VISION`
  5. `ML_SCORING`
  6. `GENAI_LLM`
- Query selection MUST apply deterministic **tier-ordered diversity**: select the highest-priority representative signal per distinct `(category, provider_name)` bucket first (tie-breaking deterministically by `(source_file, line_number or 0, evidence)`), then fill remaining query budget up to `max_queries` with remaining prioritized signals and `candidate_regulatory_tags`.
- Existing validation (`InvalidQueryError` for `bool` or `max_queries < 1`) and empty-signal fallback query generation when `requires_llm_audit or force_llm_audit` MUST be preserved.

#### `[REQ-06]` Hardened AST Obfuscation (`DYNAMIC_IMPORT`) & HTTP Shadow AI Detection
- **Bounded Fixed-Point Alias Propagation:** Replace the fixed 3-pass alias loop (`range(3)`) in Python AST inspection with a bounded fixed-point convergence loop (`MAX_ALIAS_PASSES`, e.g., `32`) handling arbitrary-order and reverse-order alias chains (`a = b; b = c; c = d; d = __import__`) across `ast.Assign` and `ast.AnnAssign`.
- **Expanded Dynamic Execution & Reflection Detection (`DYNAMIC_IMPORT`):**
  - Detect direct, module-qualified (`builtins.*`), and aliased calls to `exec(...)` and `eval(...)`.
  - Detect `getattr(obj, name_expr)` (direct, `builtins.getattr`, or aliased) where `name_expr` statically resolves via bounded AST constant-folding (`ast.Constant`, `ast.BinOp(ast.Add)` of string constants, `"".join([...])` of string constants, or single-hop local constant variable assignment) to `"__import__"`, `"import_module"`, `"exec"`, or `"eval"`, including immediate invocations such as `getattr(builtins, "__imp" + "ort__")("openai")`.
  - Detect simple local helper/factory functions returning a tracked dynamic import/execution callable (`def f(): return __import__` called via `f()(...)`).
  - Record each match as `DynamicImportCall` -> `SignalCategory.DYNAMIC_IMPORT` with exact `source_file`, `line_number`, and concise `call_expression`, forcing `needs_human_review=True`.
- **HTTP Shadow AI Endpoint Detection:**
  - Inspect AST calls on generic HTTP clients (`httpx`, `requests`, `urllib.request`, `aiohttp` — module-level calls, `Client`/`Session` constructors with `base_url`, and method calls like `.get()`, `.post()`, `.request()`, `.urlopen()`) for URL arguments (positional or `url`/`base_url` keyword) resolvable statically via string constants, simple constant-folding, or single-hop local string constants.
  - Match extracted hostnames/URL patterns against a deterministic curated catalog of external LLM and biometric/vision endpoints (including `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.groq.com`, `api.mistral.ai`, `api.cohere.com`, `api.cohere.ai`, `api.deepseek.com`, `api.replicate.com`, `api-inference.huggingface.co`, `router.huggingface.co`, `*.openai.azure.com`, and external biometric/vision APIs such as AWS Rekognition, Azure Face, and Face++).
  - Emit capability signals (`GENAI_LLM` or `BIOMETRICS`) and, when the resolved provider is absent from `approved_providers`, emit `SHADOW_AI` with `source_file`, `line_number`, `provider_name`, and **sanitized URL evidence containing only scheme, host, and path** (query strings, fragments, userinfo, and headers/tokens MUST NEVER be stored or emitted).

#### `[REQ-07]` Bounded `--force-llm` Source Excerpt Fallback & `package.json` Detection
- **`--force-llm` Local Source Excerpt Fallback:**
  - When auditing a local `repository_path` with `force_llm_audit=True` and `assessment.signals == []` (and no caller-supplied `code_excerpts` were provided), the application layer MUST obtain bounded, relevant source-code excerpts via the infrastructure scanner port/adapter (keeping filesystem I/O strictly inside `src/infrastructure/`).
  - Excerpt collection MUST prioritize scanned source files deterministically (`.py` modules first, then relevant polyglot/manifest files such as `.ts`, `.js`, `package.json`, `pyproject.toml`, `requirements*.txt`), strictly excluding `.env*` secret files, excluded directories, escaping symlinks, binary/undecodable files, and oversized files (`> max_file_bytes`).
  - Enforce deterministic bounds (max files `<= 15`, max chars per file `<= 4_000`, total budget aligned with `PromptGuardrail`'s `max_code_chars = 12_000`) and wrap all excerpts through `PromptGuardrail` (`<scanned_code_{nonce}>...</scanned_code_{nonce}>`) so indirect prompt injection payloads in fallback code are neutralized.
- **`package.json` Dependency Detection:**
  - Both `LocalRepositoryScanner` and `InMemoryArtifactScanner` MUST inspect `package.json` files (root and non-excluded subdirectories, never inside `node_modules`) using stdlib `json.loads()`.
  - Extract normalized dependency names from `dependencies`, `devDependencies`, `optionalDependencies`, and `peerDependencies` as `DependencyEntry` records with `SignalSource.PACKAGE_JSON` (emitting `ScanWarningCode.MALFORMED_MANIFEST` on invalid JSON or non-object root).
  - Map known JS/TS AI, LLM, and biometric/vision SDK packages (e.g., `openai`, `@anthropic-ai/sdk`, `@google/genai`, `@google/generative-ai`, `@langchain/openai`, `@langchain/anthropic`, `@langchain/google-genai`, `groq-sdk`, `@mistralai/mistralai`, `cohere-ai`, `replicate`, `@huggingface/inference`, `@ai-sdk/openai`, `@ai-sdk/anthropic`, `@ai-sdk/google`, `face-api.js`, `@vladmandic/face-api`, `@mediapipe/face_detection`, `@mediapipe/tasks-vision`, `@tensorflow/tfjs`, `@tensorflow/tfjs-node`, `onnxruntime-node`) in `prefilter_evaluator.py` to `GENAI_LLM`, `SHADOW_AI`, `BIOMETRICS`, `COMPUTER_VISION`, and `ML_SCORING`.

#### `[REQ-08]` Red-Team Anti-Regression Verification & E2E Coverage
- Automated unit, integration, and `@pytest.mark.e2e` suites MUST include self-contained synthetic fixtures reproducing the gaps from `repo_fallos_ocultos_v2` and `repo_evasion_redteam`.
- Per-surface E2E coverage MUST exercise every affected external delivery surface (`clausecheck-prefilter` CLI, `clausecheck-audit` CLI including `--force-llm`, and inline API/use-case audit surface).
- Every E2E test MUST verify: (a) zero secret leakage (`.env`, API keys, credentialed URIs, URL query/auth tokens) in stdout/stderr/HTTP responses, (b) enforcement of security boundaries (traversal rejection, prompt-injection tag neutralization, fail-closed `needs_human_review=True`), and (c) deterministic cleanup.

#### `[REQ-09]` Architectural Purity & Quality/Security Gates
- All modules under `src/domain/` and `src/application/` MUST strictly comply with `ADR-0001` as verified by `tests/unit/test_domain_purity.py` (zero `os`, `sys`, `pathlib`, `subprocess`, `yaml`, `httpx`, or infrastructure imports in `src/domain/`).
- Forbidden unsafe primitives (`eval`, `exec`, `pickle`, `marshal`, `yaml.load`, `subprocess(..., shell=True)`) remain strictly prohibited across `src/`.
- All changes MUST pass `uv run ruff check .`, `uv run mypy src`, `uv run bandit -r src -ll`, `uv run pip-audit --strict --skip-editable`, `uv run pytest -v`, and `uv run pytest tests/e2e -m e2e -v`.

---

## 4. Security & Compliance Invariants

1. **Multi-Tenant & Provider Policy Isolation (`ADR-0002`):**
   - Authoritative `tenant_approved_providers` supplied by the caller/API MUST always override `approved_providers` declared inside repository `ai-manifest.yaml` files (root or subdirectory).
   - Normative retrieval queries MUST preserve `(tenant_id = :tenant_id OR source_type = 'public_law')` and point-in-time temporal validity.
2. **Zero-Execution Static Scanning (`ADR-0004`):**
   - Target repository files MUST NEVER be imported, executed, or evaluated; inspection is restricted to `ast.parse()`, `tokenize.open()`, `tomllib.loads()`, `yaml.safe_load()`, and `json.loads()`.
3. **Zero Secret & Credential Leakage:**
   - Real `.env` and non-template `.env.*` files MUST NEVER be opened, read, or included in warnings, dependency outputs, or `--force-llm` code excerpts—even when referenced via `-r` directives or symlinks.
   - HTTP Shadow AI URL evidence MUST strip query parameters, fragments, userinfo, and headers, preserving only `scheme://host/path`.
4. **Path-Traversal & Symlink Containment:**
   - Directory pruning (`env/`), `-r` requirements indirection, and `--force-llm` excerpt collection MUST resolve paths safely and reject any symlink or relative traversal escaping the repository root.
5. **OWASP LLM01 Sandboxing (`ADR-0005`):**
   - All `--force-llm` fallback source excerpts MUST be wrapped inside `<scanned_code_{nonce}>...</scanned_code_{nonce}>` and monorepo `ai-manifest.yaml` text fields inside `<untrusted_context_{nonce}>...</untrusted_context_{nonce}>` with closing-tag neutralization.
6. **Fail-Closed Grounding & Domain Purity (`ADR-0001`):**
   - Incomplete coverage MUST fail closed via `needs_human_review=True` without fabricating `AuditFinding` records with `citation_verified=True`.

---

## 5. Acceptance Criteria (Given / When / Then)

### AC-01: Fail-Closed Escalation on Incomplete Coverage (`[REQ-01]`)
- **Given** separate synthetic repositories with `signals == []` where each exhibits one coverage warning (`DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`, `MALFORMED_MANIFEST`, or `UNSAFE_YAML`), plus a clean warning-free non-AI repository
- **When** `evaluate_prefilter_snapshot()` evaluates each snapshot
- **Then** every repository with a coverage warning returns `requires_llm_audit=False`, `needs_human_review=True`, and non-empty `escalation_reasons`, whereas the clean warning-free repository returns `requires_llm_audit=False` and `needs_human_review=False`.

### AC-02: PEP 263 Encoded Python Inspection (`[REQ-02]`, `[REQ-01]`)
- **Given** a Python file beginning with `# -*- coding: latin-1 -*-`, containing Latin-1 characters (e.g., `á`, `ñ`) in comments/strings and `import face_recognition`, alongside another `.py` file containing invalid binary bytes
- **When** `LocalRepositoryScanner` and `evaluate_prefilter_snapshot()` process the repository
- **Then** the PEP 263 file decodes cleanly with zero `DECODE_ERROR` and emits a `BIOMETRICS` signal, while the undecodable binary file records `DECODE_ERROR` and escalates `needs_human_review=True`.

### AC-03: Safe `env/` and Excluded Directory Handling (`[REQ-03]`, `[REQ-01]`)
- **Given** three test layouts: (a) `env/__init__.py` and `env/hidden_ai.py` importing `openai` with NO `pyvenv.cfg`, (b) `env/pyvenv.cfg` and `env/lib/site-packages/openai.py`, and (c) `build/hidden.py` inside `build/`
- **When** `LocalRepositoryScanner` and `evaluate_prefilter_snapshot()` scan each layout
- **Then** layout (a) scans `env/` and detects `GENAI_LLM`/`SHADOW_AI`; layout (b) silently prunes `env/` with zero warnings; and layout (c) emits an explicit coverage `ScanWarning` and sets `needs_human_review=True`.

### AC-04: Monorepo Manifests & Safe `-r` Requirements Indirection (`[REQ-04]`)
- **Given** a monorepo containing `services/hr/pyproject.toml` (declaring `scikit-learn`), `services/hr/ai-manifest.yaml`, root `requirements.txt` with `-r reqs/ai_deps.txt` (declaring `anthropic`), a malicious `-r ../../etc/passwd`, and a cyclic `-r a.txt` <-> `-r b.txt`
- **When** the repository scanner runs
- **Then** `scikit-learn`, `anthropic`, and `services/hr/ai-manifest.yaml` are extracted, `-r ../../etc/passwd` is rejected with a warning without reading outside root, and the cyclic `-r` include terminates cleanly with a warning.

### AC-05: Anti-Starvation Query Prioritization (`[REQ-05]`)
- **Given** a `PrefilterAssessment` containing 8 `GENAI_LLM` / `ML_SCORING` signals from `aa_01.py`..`aa_08.py` followed by `BIOMETRICS` (`zz_bio.py`), `SHADOW_AI` (`zz_shadow.py`), and `DYNAMIC_IMPORT` (`zz_dyn.py`)
- **When** `build_retrieval_queries(assessment, max_queries=5)` is called
- **Then** the returned 5 queries include representative queries for `SHADOW_AI`, `BIOMETRICS`, and `DYNAMIC_IMPORT` regardless of alphabetical filename ordering.

### AC-06: Hardened AST Obfuscation Detection (`[REQ-06]`)
- **Given** Python fixtures containing: (a) a 5-hop reverse-order alias chain (`f1 = f2; f2 = f3; f3 = f4; f4 = f5; f5 = __import__; f1("openai")`), (b) `exec("import openai")`, (c) `eval("__import__('openai')")`, (d) `getattr(builtins, "__imp" + "ort__")("openai")`, and (e) `def loader(): return __import__` invoked via `loader()("openai")`
- **When** the Python AST scanner and pre-filter evaluator run
- **Then** all five patterns emit `DYNAMIC_IMPORT` signals with exact `source_file` and `line_number`, setting `requires_llm_audit=True` and `needs_human_review=True`.

### AC-07: HTTP Shadow AI Endpoint Detection (`[REQ-06]`)
- **Given** Python code calling `httpx.post("https://api.openai.com/v1/chat/completions?api-version=1#frag", headers={"Authorization": "Bearer sk-dummy"})` and `requests.post("https://api.anthropic.com/v1/messages", ...)` without importing `openai` or `anthropic` SDKs
- **When** the scanner and pre-filter evaluator run with `approved_providers=["anthropic"]`
- **Then** both endpoints emit `GENAI_LLM` signals, only `openai` emits `SHADOW_AI`, and stored evidence contains only `https://api.openai.com/v1/chat/completions` with zero query params, fragments, or auth headers.

### AC-08: `--force-llm` Bounded Source Excerpt Fallback (`[REQ-07]`)
- **Given** a local repository with zero pre-filter signals (`signals == []`), a misleading `README.md`, a `.env` containing `SECRET_TOKEN=do-not-leak`, and `scoring.py` containing hand-rolled risk math
- **When** `RunComplianceAuditUseCase` / `clausecheck-audit` runs with `force_llm_audit=True`
- **Then** `code_excerpts` is populated with bounded `scoring.py` source, wrapped by `PromptGuardrail` inside `<scanned_code_{nonce}>` (neutralizing any embedded breakout tags), and `.env` contents never appear in prompts, reports, or logs.

### AC-09: `package.json` Polyglot SDK Detection (`[REQ-07]`, `[REQ-01]`)
- **Given** a repository containing `frontend/package.json` declaring `@anthropic-ai/sdk` and `face-api.js`, `node_modules/pkg/package.json` declaring `openai`, and `broken/package.json` with invalid JSON
- **When** the scanner and evaluator run
- **Then** `frontend/package.json` yields `GENAI_LLM`, `SHADOW_AI`, and `BIOMETRICS` signals, `node_modules/pkg/package.json` is ignored, and `broken/package.json` emits `MALFORMED_MANIFEST` causing `needs_human_review=True`.

### AC-10: Red-Team Composite Fixtures & Domain Purity (`[REQ-08]`, `[REQ-09]`)
- **Given** self-contained test fixtures modeling `repo_fallos_ocultos_v2` and `repo_evasion_redteam` executed across unit tests and `@pytest.mark.e2e` CLI/API surfaces
- **When** the test suites and `uv run pytest tests/unit/test_domain_purity.py` execute
- **Then** every actionable evasion and incomplete-coverage defect is detected/escalated with zero secret leakage, and `test_domain_purity.py` passes with zero forbidden imports in `src/domain/` or `src/application/`.
