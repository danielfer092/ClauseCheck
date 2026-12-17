# Implementation Tasks: Pre-Filter Hardening & Fail-Closed Coverage (`007-prefilter-hardening-and-fail-closed`)

> **Execution Discipline:** Follow strict `RED -> GREEN -> REFACTOR` TDD order from inner layers (`domain`) outward to `application`, `infrastructure`, `ADR`, and `e2e`. Do not skip verification commands between tasks. Maintain `ADR-0001`, `ADR-0004`, `ADR-0005`, and `ADR-0009` invariants throughout.

---

## Phase 1: Domain Layer (`src/domain/`)

- [x] **TASK-01:** Extend pre-filter domain entities (`SignalSource`, `ScanWarningCode`, `HttpEndpointCall`, `RepositoryScanSnapshot`) and verify domain purity
  - **Files:** `src/domain/entities/prefilter.py`, `src/domain/entities/__init__.py`, `tests/unit/test_prefilter_entities.py`, `tests/unit/test_domain_purity.py`
  - **Covers:** `[REQ-01]`, `[REQ-03]`, `[REQ-06]`, `[REQ-07]`, `[REQ-09]`, `AC-07`, `AC-09`, `AC-10`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_prefilter_entities.py` verifying: (1) `SignalSource.PACKAGE_JSON` and `SignalSource.HTTP_ENDPOINT` enum values; (2) `ScanWarningCode.EXCLUDED_DIR_WITH_CODE`; (3) immutable `HttpEndpointCall` normalizing `host` to lowercase and stripping query strings, fragments, and userinfo via `urllib.parse.urlsplit` (rejecting non-HTTP schemes or missing hosts); and (4) `RepositoryScanSnapshot(http_endpoints=...)` defaulting to `[]` for backwards compatibility.
    - **GREEN:** Update `SignalSource`, `ScanWarningCode`, `HttpEndpointCall`, and `RepositoryScanSnapshot` in `src/domain/entities/prefilter.py` and re-export `HttpEndpointCall` in `src/domain/entities/__init__.py`.
    - **REFACTOR:** Confirm `urllib.parse` passes `tests/unit/test_domain_purity.py` with zero forbidden imports in `src/domain/`.
  - **Verification:** `uv run pytest tests/unit/test_prefilter_entities.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-02:** Define `SourceExcerptExtractor` port in `src/domain/ports/`
  - **Files:** `src/domain/ports/repository_scanner.py`, `src/domain/ports/__init__.py`, `tests/unit/test_sprint2_ports.py`
  - **Covers:** `[REQ-07]`, `[REQ-09]`, `AC-08`, `AC-10`
  - **TDD Steps:**
    - **RED:** Add protocol conformance tests in `tests/unit/test_sprint2_ports.py` asserting that `SourceExcerptExtractor` is `@runtime_checkable`, exposes `async def extract_fallback_excerpts(self, repository_path: str, *, max_files: int = 15, max_chars_per_file: int = 4_000, max_total_chars: int = 12_000) -> list[tuple[str, str]]`, and does not break existing `RepositoryScanner` or `InlineArtifactScanner` stubs.
    - **GREEN:** Add `SourceExcerptExtractor` to `src/domain/ports/repository_scanner.py` and export it in `src/domain/ports/__init__.py`.
    - **REFACTOR:** Verify clean docstrings and zero `pathlib`/I/O imports in `src/domain/ports/`.
  - **Verification:** `uv run pytest tests/unit/test_sprint2_ports.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-03:** Implement unconditional fail-closed coverage escalation, `match_http_ai_endpoint()`, and npm SDK catalogs in `prefilter_evaluator.py`
  - **Files:** `src/domain/services/prefilter_evaluator.py`, `src/domain/services/__init__.py`, `tests/unit/test_prefilter_evaluator.py`
  - **Covers:** `[REQ-01]`, `[REQ-06]`, `[REQ-07]`, `AC-01`, `AC-07`, `AC-09`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_prefilter_evaluator.py` covering: (1) every coverage warning (`DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`, `MALFORMED_MANIFEST`, `UNSAFE_YAML`, `EXCLUDED_DIR_WITH_CODE`) with `signals == []` produces `requires_llm_audit=False`, `needs_human_review=True`, and deduplicated deterministic `escalation_reasons`, while warning-free clean repos keep `needs_human_review=False`; (2) `match_http_ai_endpoint()` and `snapshot.http_endpoints` classify known LLM/biometric endpoints (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `*.openai.azure.com`, `rekognition.*.amazonaws.com`, `*.cognitiveservices.azure.com/face/...`, etc.) into `GENAI_LLM`/`BIOMETRICS` and `SHADOW_AI` unless in `approved_providers`; (3) `SignalSource.PACKAGE_JSON` entries match scoped npm packages (`@anthropic-ai/sdk`, `@google/genai`, `@ai-sdk/openai`, `face-api.js`, `@vladmandic/face-api`, `@mediapipe/face_detection`, `@tensorflow/tfjs`) without PEP 503 mangling.
    - **GREEN:** Refactor `evaluate_prefilter_snapshot()` to evaluate `_COVERAGE_WARNING_REASONS` outside `if requires_llm_audit:`, implement and export `match_http_ai_endpoint()`, evaluate `snapshot.http_endpoints`, and add `_NPM_PROVIDER_MAP` / `_NPM_CAPABILITY_MAP` + `_normalize_npm_package()`.
    - **REFACTOR:** Deduplicate provider + Shadow AI signal emission across imports, SDK calls, dependencies, and HTTP endpoints via a shared helper.
  - **Verification:** `uv run pytest tests/unit/test_prefilter_evaluator.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-04:** Implement risk-prioritized, category-diverse `build_retrieval_queries()` against alphabetical starvation
  - **Files:** `src/domain/services/audit_rules.py`, `tests/unit/test_audit_rules.py`
  - **Covers:** `[REQ-05]`, `AC-05`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_audit_rules.py` verifying: (1) a snapshot with 8 `GENAI_LLM`/`ML_SCORING` signals in `aa_01.py`..`aa_08.py` followed by `BIOMETRICS` (`zz_bio.py`), `SHADOW_AI` (`zz_shadow.py`), and `DYNAMIC_IMPORT` (`zz_dyn.py`) returns `SHADOW_AI`, `BIOMETRICS`, and `DYNAMIC_IMPORT` queries within `max_queries=5`; (2) category-diverse pass covers distinct `(category, provider_name)` buckets before repeating categories; (3) existing `InvalidQueryError` validation and empty-signal fallback query under `force_llm_audit=True` remain intact.
    - **GREEN:** Implement `_SIGNAL_CATEGORY_PRIORITY`, `_TAG_PRIORITY`, deterministic sort key, and two-pass `(category, provider_name)` selection in `build_retrieval_queries()` (`src/domain/services/audit_rules.py`).
    - **REFACTOR:** Ensure deterministic tie-breaking by `(source_file, line_number or 0, provider_name or "", evidence)` and re-run all `audit_rules` tests.
  - **Verification:** `uv run pytest tests/unit/test_audit_rules.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 2: Application Layer (`src/application/`)

- [x] **TASK-05:** Wire bounded `--force-llm` source excerpt fallback in `RunComplianceAuditUseCase`
  - **Files:** `src/application/use_cases/run_compliance_audit.py`, `tests/unit/test_run_compliance_audit_use_case.py`
  - **Covers:** `[REQ-07]`, `[REQ-09]`, `AC-08`
  - **TDD Steps:**
    - **RED:** Add unit tests in `tests/unit/test_run_compliance_audit_use_case.py` covering: (1) `repository_path` with `force_llm_audit=True` and `signals == []` invokes `SourceExcerptExtractor.extract_fallback_excerpts(max_files=15, max_chars_per_file=4_000, max_total_chars=12_000)` (including auto-binding when `local_scanner` implements `SourceExcerptExtractor`) and passes non-empty `code_excerpts` to `AuditEngine`; (2) `repository_path` with `force_llm_audit=False` or non-empty `signals` skips fallback excerpt extraction; (3) `inline_payload` with `force_llm_audit=True` and `signals == []` extracts bounded `.py` + non-`.py` fallback files (`.ts`, `.js`, `package.json`, `pyproject.toml`, `requirements*.txt`) within `12_000` chars while never including `.env*`; (4) verify excerpts flow cleanly into `build_guardrailed_payload()` -> `<scanned_code_{nonce}>`.
    - **GREEN:** Update `RunComplianceAuditUseCase.__init__()`, `_resolve_inputs()`, and `_extract_inline_excerpts()` in `src/application/use_cases/run_compliance_audit.py`.
    - **REFACTOR:** Confirm `src/application/` still imports ONLY from `src/domain/` and Python stdlib via `test_domain_purity.py`.
  - **Verification:** `uv run pytest tests/unit/test_run_compliance_audit_use_case.py tests/unit/test_domain_purity.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 3: Infrastructure Layer (`src/infrastructure/scanners/`)

- [x] **TASK-06:** Create `ast_inspector.py` with PEP 263 (`tokenize.open`), bounded fixed-point alias propagation, reflection/eval/exec detection, and HTTP Shadow AI extraction
  - **Files:** `src/infrastructure/scanners/ast_inspector.py`, `tests/unit/test_repository_scanner.py`, `tests/unit/test_in_memory_artifact_scanner.py`
  - **Covers:** `[REQ-02]`, `[REQ-06]`, `AC-02`, `AC-06`, `AC-07`
  - **TDD Steps:**
    - **RED:** Add unit tests covering: (1) PEP 263 `# -*- coding: latin-1 -*-` `.py` file decoding cleanly while corrupted binary/unknown-encoding `.py` files emit `DECODE_ERROR`; (2) 5-hop reverse-order alias chain (`f1 = f2; ...; f5 = __import__; f1("openai")`), `exec("import openai")`, `eval("__import__('openai')")`, `getattr(builtins, "__imp" + "ort__")("openai")`, `"".join(["__imp", "ort__"])`, and factory `def loader(): return __import__` invoked via `loader()("openai")`; (3) HTTP calls via `httpx`, `requests`, `urllib.request`, and `aiohttp` (module-level, `Client(base_url=...)`, and `async with` session methods) targeting `api.openai.com` / `api.anthropic.com` / etc. with query strings, fragments, and auth headers stripped to `scheme://host/path`.
    - **GREEN:** Create `src/infrastructure/scanners/ast_inspector.py` implementing `inspect_python_file()` (`tokenize.open()`), `inspect_python_source()` (`MAX_ALIAS_PASSES = 32`, `_eval_static_str()` bounded to depth `6` and `2_048` chars), dynamic-loader detection, and sanitized `HttpEndpointCall` extraction filtered by `match_http_ai_endpoint()`.
    - **REFACTOR:** Deduplicate nested `getattr(...)` immediate calls so a single expression on one line does not emit redundant duplicate warnings/signals; ensure `mypy --strict` and `bandit -r src -ll` pass cleanly.
  - **Verification:** `uv run pytest tests/unit/test_repository_scanner.py tests/unit/test_in_memory_artifact_scanner.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-07:** Create `manifest_parsers.py` with monorepo discovery helpers, safe recursive `-r` resolution, `package.json`, and `ai-manifest.yaml` aggregation
  - **Files:** `src/infrastructure/scanners/manifest_parsers.py`, `tests/unit/test_repository_scanner.py`, `tests/unit/test_in_memory_artifact_scanner.py`
  - **Covers:** `[REQ-04]`, `[REQ-07]`, `AC-04`, `AC-09`
  - **TDD Steps:**
    - **RED:** Add unit tests covering: (1) subdirectory `pyproject.toml`, `ai-manifest.yaml`, and `requirements*.txt`; (2) `-r reqs/ai_deps.txt`, `--requirement=...`, diamond includes (parsed once without false cycle error), cyclic `-r a.txt <-> b.txt` (`MALFORMED_MANIFEST`), depth `> 8` bound (`MALFORMED_MANIFEST`), escaping `-r ../../etc/passwd` (`MALFORMED_MANIFEST` / `SYMLINK_OUTSIDE_ROOT`), and `-r .env` rejection without ever reading `.env`; (3) `package.json` dependency extraction across `dependencies`/`devDependencies`/`optionalDependencies`/`peerDependencies` and `MALFORMED_MANIFEST` on broken JSON; (4) monorepo `ai-manifest.yaml` aggregation where root takes precedence, subdir free text is namespaced, and subdir `approved_providers` do not widen trust across multiple subdirs.
    - **GREEN:** Create `src/infrastructure/scanners/manifest_parsers.py` implementing all pure/disk/inline manifest helpers with `yaml.safe_load()`, `tomllib.loads()`, and `json.loads()`.
    - **REFACTOR:** Keep disk vs. inline `-r` traversal sharing one core resolver loop parameterized by a small reader callback.
  - **Verification:** `uv run pytest tests/unit/test_repository_scanner.py tests/unit/test_in_memory_artifact_scanner.py -v`; `uv run mypy src`; `uv run ruff check .`

- [x] **TASK-08:** Refactor `python_repository_scanner.py` for safe `env/`/`build/` pruning, monorepo parity, and `SourceExcerptExtractor`
  - **Files:** `src/infrastructure/scanners/python_repository_scanner.py`, `src/infrastructure/scanners/__init__.py`, `tests/unit/test_repository_scanner.py`, `tests/unit/test_in_memory_artifact_scanner.py`
  - **Covers:** `[REQ-02]`, `[REQ-03]`, `[REQ-04]`, `[REQ-06]`, `[REQ-07]`, `AC-02`, `AC-03`, `AC-04`, `AC-08`, `AC-09`
  - **TDD Steps:**
    - **RED:** Add unit tests covering: (1) `env/` with `env/__init__.py` + `env/hidden_ai.py` (no `pyvenv.cfg`) IS scanned and emits signals, whereas `env/pyvenv.cfg` is pruned silently; (2) `build/hidden.py` emits `ScanWarningCode.EXCLUDED_DIR_WITH_CODE` without leaking silently; (3) `LocalRepositoryScanner.extract_fallback_excerpts()` prioritizes `.py` (via `tokenize.open()`) over polyglot/manifest Tier 2 files, enforces `max_files`/`max_chars_per_file`/`max_total_chars`, and strictly excludes `.env*`, escaping symlinks, and binary files; (4) `InMemoryArtifactScanner` achieves full parity on monorepo manifests, `-r`, `package.json`, AST obfuscation, and `http_endpoints`.
    - **GREEN:** Wire `ast_inspector.py` and `manifest_parsers.py` into `LocalRepositoryScanner` and `InMemoryArtifactScanner` in `src/infrastructure/scanners/python_repository_scanner.py`, implement safe pruning (`pyvenv.cfg` + `_dir_contains_python_source`), and implement `extract_fallback_excerpts()`.
    - **REFACTOR:** Keep `DEFAULT_EXCLUDED_DIRS` and public scanner exports backwards compatible; verify all existing Sprint 2–6 tests still pass.
  - **Verification:** `uv run pytest tests/unit/test_repository_scanner.py tests/unit/test_in_memory_artifact_scanner.py tests/unit/test_prefilter_end_to_end.py -v`; `uv run mypy src`; `uv run ruff check .`

---

## Phase 4: ADR, Red-Team Anti-Regression & Per-Surface E2E Verification

- [x] **TASK-09:** Author `ADR-0009` and cross-link from `ADR-0000` index and `ADR-0004`
  - **Files:** `docs/adr/0009-fail-closed-prefilter-coverage-and-excerpt-isolation.md`, `docs/adr/0000-index.md`, `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md`
  - **Covers:** `[REQ-01]`, `[REQ-07]`, `[REQ-09]`
  - **TDD Steps:**
    - **RED:** Verify `docs/adr/0000-index.md` and `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md` match existing MADR conventions and do not yet reference Sprint 7 invariants.
    - **GREEN:** Create `docs/adr/0009-fail-closed-prefilter-coverage-and-excerpt-isolation.md` documenting: (1) unconditional fail-closed `needs_human_review=True` on incomplete scan coverage decoupled from `€0` short-circuiting (`requires_llm_audit=False`); and (2) `SourceExcerptExtractor` port isolating `--force-llm` fallback reads under `ADR-0005` nonce XML guardrails. Update `docs/adr/0000-index.md` and add a cross-link note in `docs/adr/0004-zero-cost-ast-prefilter-before-llm-invocation.md`.
    - **REFACTOR:** Verify all Markdown links resolve accurately.
  - **Verification:** `uv run ruff check .`; `uv run mypy src`

- [x] **TASK-10:** Implement composite red-team anti-regression unit suite and per-surface `@pytest.mark.e2e` suite, then run all verification gates
  - **Files:** `tests/unit/test_redteam_prefilter_regression.py`, `tests/e2e/test_prefilter_hardening_e2e.py`
  - **Covers:** `[REQ-01]`–`[REQ-09]`, `AC-01`–`AC-10`
  - **TDD Steps:**
    - **RED:** Write failing composite regression tests in `tests/unit/test_redteam_prefilter_regression.py` modeling `repo_fallos_ocultos_v2` (PEP 263, `>1 MiB` oversized file, `DECODE_ERROR` with `signals == []`, non-venv `env/` + `build/` code, monorepo `services/hr/` + `-r reqs/ai_deps.txt` + traversal/cycle, 5-hop reverse alias + `exec`/`eval`/`getattr`/factory, alphabetical starvation `aa_01..aa_08` + `zz_bio`) and `repo_evasion_redteam` (raw `httpx`/`requests` external endpoints, `package.json`, `--force-llm` empty-signal excerpt fallback with `.env` secret isolation), plus per-surface `@pytest.mark.e2e` tests in `tests/e2e/test_prefilter_hardening_e2e.py` covering `clausecheck-prefilter` CLI subprocess, `clausecheck-audit --force-llm` CLI/stack surface, and inline API/use-case surface.
    - **GREEN:** Verify every assertion passes against the hardened implementation, asserting (a) zero secret leakage (`.env`, API keys, URL query/auth tokens) in stdout/stderr/HTTP responses, (b) enforcement of traversal, prompt-injection tag neutralization, and fail-closed `needs_human_review=True` boundaries, and (c) deterministic `finally` cleanup.
    - **REFACTOR:** Ensure clean fixture isolation (`tmp_path`), zero leftover temp/DB state, and run the complete quality & security gate suite (`ruff`, `mypy`, `test_domain_purity.py`, `bandit`, `pip-audit`, unit+integration `pytest`, and `pytest tests/e2e -m e2e`).
  - **Verification:** `uv run ruff check .`; `uv run mypy src`; `uv run pytest tests/unit/test_domain_purity.py -v`; `uv run bandit -r src -ll`; `uv run pip-audit --strict --skip-editable`; `uv run pytest -v`; `uv run pytest tests/e2e -m e2e -v`
