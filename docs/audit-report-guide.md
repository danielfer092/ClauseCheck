# Understanding ClauseCheck Audit Reports & Flags

Quick reference for every verdict field, risk level, grounding status, pre-filter signal, warning code, human-review trigger, and CI exit code emitted by ClauseCheck (`AuditReport`, `PrefilterAssessment`, and `clausecheck-audit`).

---

## 1. Top-Level `AuditReport` Verdict Fields

| Field | Possible Values / Type | Meaning & Why It Fires |
| --- | --- | --- |
| `overall_risk_level` | `UNACCEPTABLE`, `HIGH`, `LIMITED`, `MINIMAL` | Highest `risk_level` among verified `findings` (`compute_overall_risk_level`). Defaults to `MINIMAL` when there are no verified violations or when the repo short-circuited cleanly at `€0`. |
| `short_circuited` | `true` / `false` | `true` when `prefilter_assessment.signals` is empty and `--force-llm` / `force_llm_audit` is `false`. No LLM call was billed (`€0` path). |
| `grounding_status` | `VERIFIED`, `PARTIAL`, `FAILED`, `SHORT_CIRCUITED` | Outcome of deterministic citation grounding (`ADR-0005`). See Section 2. |
| `needs_human_review` | `true` / `false` | Fail-closed escalation flag (`ADR-0009`). Fires whenever static coverage is incomplete, dynamic obfuscation is present, intent context is missing, or LLM citations were quarantined. See Section 6. |
| `escalation_reasons` | `list[str]` | Exact human-readable explanations for every condition that set `needs_human_review = true`. |
| `rejected_findings_count` | `int >= 0` | Number of candidate LLM findings dropped by the deterministic citation verifier because their `chunk_id`, `article_ref`, or `valid_from` could not be verified against active retrieved chunks. |
| `verification_warnings` | `list[str]` | Specific rejection reasons emitted by `CitationVerifier` for quarantined findings. |
| `unresolved_cross_references` | `list[str]` | Cross-references (format `"<Source Norm> -> <Ref>"`) that could not be resolved to an active chunk on `audit_date` inside the allowed hop budget. |
| `retrieved_chunks_count` | `int >= 0` | Total active normative chunks fetched via PostgreSQL + `pgvector` hybrid RRF and cross-reference resolution (`0` when short-circuited). |
| `retrieved_provenance` | `list[RetrievedChunkProvenance]` | Exact traceability records (`chunk_id`, `norm_name`, `article_ref`, `valid_from`, `hierarchy_level`, `source_type`, `via_cross_reference`) backing the audit. |
| `citation_retry_attempts` | `int >= 0` | Number of bounded LangGraph self-correction loops executed when candidate findings failed citation verification. |

---

## 2. `grounding_status` Values

| Status | Trigger Condition | Operational Meaning |
| --- | --- | --- |
| `SHORT_CIRCUITED` | `short_circuited = true` | Zero pre-filter signals and LLM bypassed (`€0`). Still check `needs_human_review` for incomplete-coverage warnings (`ADR-0009`). |
| `VERIFIED` | LLM audit ran and `rejected_findings_count == 0` | Every reported finding matched an active retrieved chunk (`chunk_id`, canonicalized `article_ref`, `valid_from`). |
| `PARTIAL` | `rejected_findings_count > 0` AND at least 1 finding verified | Valid findings are returned; invalid candidate findings were quarantined and `needs_human_review` was forced to `true`. |
| `FAILED` | `rejected_findings_count > 0` AND `0` findings verified | All candidate LLM findings failed deterministic verification and were quarantined; `needs_human_review` is forced to `true`. |

---

## 3. Per-Finding `AuditFinding` Fields

| Field | Meaning |
| --- | --- |
| `risk_level` | EU AI Act–aligned severity (`UNACCEPTABLE`, `HIGH`, `LIMITED`, `MINIMAL`). |
| `source_file` / `line_number` | Exact repository-relative file path and 1-based line number (when known). |
| `evidence` | Code, dependency, HTTP endpoint, or manifest snippet that triggered the finding. |
| `violated_clause_ref` | Canonical regulatory clause identifier (e.g., `Annex III`, `Art. 5(1)(e)`, `Art. 50`, `POL-AI-001`). |
| `chunk_id` / `version_date` | Exact UUID and effective `valid_from` date of the authoritative PostgreSQL chunk. Required whenever `citation_verified = true`. |
| `explanation` | Why the detected pattern implicates that clause (under legal hierarchy `EU_REGULATION > NATIONAL_LAW > OFFICIAL_GUIDELINE > INTERNAL_POLICY`). |
| `required_artifact` | Optional compliance artifact required (e.g., Model Card, Transparency Notice, DPIA). |
| `needs_human_review` | Inherited as immutable `true` when the assessment required escalation or when verification flagged uncertainty. |
| `citation_verified` | Always `true` inside `AuditReport.findings` — `AuditReport` enforces a fail-closed validator rejecting unverified findings from `findings`. |

---

## 4. Pre-Filter Signals (`SignalCategory` & `SignalSource`)

### Signal Categories (`prefilter_assessment.signals[].category`)

| Category | What Triggers It | Primary Regulatory Mapping |
| --- | --- | --- |
| `BIOMETRICS` | Biometric SDK imports/dependencies (e.g., `deepface`, `face_recognition`, `@vladmandic/face-api`, `@mediapipe/face_detection`, `@mediapipe/face_mesh`) or known biometric HTTP endpoints (e.g., Face++, AWS Rekognition, Azure Face). | EU AI Act Art. 5 prohibited practices, Annex III high-risk, GDPR Art. 9 special-category data. |
| `COMPUTER_VISION` | Vision libraries/packages (e.g., `@mediapipe/tasks-vision`, `@techstark/opencv-js`, `opencv4nodejs`, OpenCV/vision imports). | EU AI Act Annex III high-risk systems review. |
| `ML_SCORING` | ML/scoring frameworks (e.g., `xgboost`, `sklearn`, `@tensorflow/tfjs`, `onnxruntime-*`). | Automated decision-making / profiling (EU AI Act Annex III, GDPR Art. 22). |
| `GENAI_LLM` | LLM SDK imports, `package.json` / `pyproject.toml` / `requirements*.txt` deps, `.env.example` key names, or known LLM HTTP endpoints (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.groq.com`, `api.mistral.ai`, `api.cohere.com`/`.ai`, `api.deepseek.com`, `api.replicate.com`, `*.huggingface.co`, `*.openai.azure.com`). | EU AI Act Art. 50 transparency & internal GenAI governance. |
| `SHADOW_AI` | Any detected AI provider (import, call, dependency, or HTTP endpoint) that is **not** listed in `tenant_approved_providers` / `--approved-provider`. | Corporate internal AI policy (`POL-AI-001` Shadow AI prohibition). |
| `DYNAMIC_IMPORT` | Static AST patterns that evade full resolution: `__import__`, `importlib.import_module`, `exec(...)`, `eval(...)`, `getattr(..., "__import__")`, and bounded fixed-point alias chains. | Incomplete static resolution — always escalates `needs_human_review = true`. |

### Signal Sources (`prefilter_assessment.signals[].source`)

| Source | Origin |
| --- | --- |
| `PYTHON_AST` | Python source parsed safely with `ast.parse` (PEP 263 decoding via `tokenize.open()`). |
| `PYPROJECT_TOML` | Dependencies from root or monorepo subdirectory `pyproject.toml`. |
| `REQUIREMENTS_TXT` | Dependencies from root or subdirectory `requirements*.txt` (including safe `-r`/`--requirement` indirection with cycle/traversal guards). |
| `PACKAGE_JSON` | Known AI/biometric/vision/ML npm dependencies from `package.json`. |
| `ENV_TEMPLATE` | Variable **key names only** from `.env.example` / `.env.template` / `.env.sample` (real `.env` files are strictly excluded). |
| `HTTP_ENDPOINT` | Sanitized literal HTTP endpoints (`scheme://host/path`, stripping query/credentials) in generic HTTP client calls (`httpx`, `requests`, `urllib`). |

---

## 5. Scanner & Coverage Warnings (`ScanWarningCode`)

Every warning below unconditionally sets `needs_human_review = true` even when `signals == []` (`short_circuited = true`) so incomplete coverage is never silently reported as clean (`ADR-0009`).

| Warning Code | Why It Fires | Escalation Message |
| --- | --- | --- |
| `MALFORMED_MANIFEST` | Invalid TOML/JSON/requirements syntax during manifest parsing. | *"Manifest parsing failed or contained unsafe YAML; human review of AI intent is required."* |
| `UNSAFE_YAML` | Unsafe YAML tags/structures rejected by `yaml.safe_load` inside `ai-manifest.yaml`. | *(Same manifest escalation reason above.)* |
| `DECODE_ERROR` | A source or manifest file could not be decoded even after PEP 263 handling. | *"One or more source or manifest files could not be decoded; static scan coverage is incomplete."* |
| `FILE_TOO_LARGE` | A file exceeded the static scan byte limit and was skipped. | *"One or more files exceeded the static scan size limit and were skipped; coverage is incomplete."* |
| `SYNTAX_ERROR` | A Python file failed `ast.parse`. | *"One or more Python files failed AST parsing; static scan coverage is incomplete."* |
| `SYMLINK_OUTSIDE_ROOT` | A symlink resolved outside the repository root and was skipped for traversal protection. | *"One or more symlinks resolved outside the repository root and were skipped; coverage is incomplete."* |
| `EXCLUDED_DIR_WITH_CODE` | An excluded build/output directory (`build/`, `dist/`) contained Python source files and was skipped. | *"One or more excluded directories contained Python source files and were skipped; coverage is incomplete."* |

---

## 6. Why `needs_human_review` Triggers (`ADR-0009`)

At runtime, `AuditReport.escalation_reasons` lists every condition that triggered `needs_human_review = true`. Use this table to understand the concrete risk behind each trigger and how to remediate it:

| Trigger | Concrete Problem / Risk | Where to Inspect & Recommended Action |
| --- | --- | --- |
| **Dynamic import obfuscation (`DYNAMIC_IMPORT`)** | Runtime loading or code execution (`__import__`, `importlib.import_module`, `exec(...)`, `eval(...)`, `getattr(..., "__import__")`, alias chains) prevents static AST analysis from knowing which AI/biometric libraries actually run. | Check `prefilter_assessment.signals[]` for `category = "DYNAMIC_IMPORT"` (`source_file:line_number`). Review the code path manually or replace dynamic loading with explicit imports. |
| **Missing functional intent context** | Risk classification under the EU AI Act depends on *intended purpose*, not only libraries. AI/high-risk signals were found (`requires_llm_audit = true`), yet the repository lacks both an `ai-manifest.yaml` `intended_purpose` and a substantive `README.md` (`>= 40` non-whitespace characters). | Add `ai-manifest.yaml` specifying `intended_purpose` and `domain`, or document the system purpose clearly in `README.md`, then re-audit. |
| **Incomplete static scan coverage (`ScanWarningCode`)** | One or more files could not be scanned reliably (encoding, size limit, syntax error, malformed/unsafe manifest, symlink escaping repo root, or Python code inside `build/`/`dist/`). **Even when `signals == []` and `short_circuited = true`, unscanned code could hide violations.** | Check `prefilter_assessment.warnings[]` for the exact `code`, `source_file`, and `message`. Fix the underlying file/manifest issue or review the skipped file manually before approving. |
| **Quarantined citations (`rejected_findings_count > 0`)** | After bounded LangGraph self-correction retries, one or more candidate LLM findings failed deterministic citation verification (`chunk_id`, canonicalized `article_ref`, or `valid_from` mismatch), leaving `grounding_status` as `PARTIAL` or `FAILED`. | Check `verification_warnings[]` and `retrieved_provenance[]`. Do not treat quarantined claims as proven violations or clean passes; perform a targeted legal/human review on the referenced source files. |

---

## 7. CLI Exit Codes (`clausecheck-audit --fail-on-risk`)

| Flag `--fail-on-risk` | Exit Code `0` | Exit Code `2` (CI Gate Blocked) |
| --- | --- | --- |
| `NONE` *(default)* | Always returns `0` on valid audit execution. | Never blocks. |
| `LIMITED` | `overall_risk_level == MINIMAL`. | `LIMITED`, `HIGH`, or `UNACCEPTABLE`. |
| `HIGH` | `MINIMAL` or `LIMITED`. | `HIGH` or `UNACCEPTABLE`. |
| `UNACCEPTABLE` | `MINIMAL`, `LIMITED`, or `HIGH`. | `UNACCEPTABLE` only. |

*(Artifacts requested via `--sarif-out`, `--model-card-out`, `--transparency-notice-out`, and `--pr-comment-out` are persisted **before** exiting with code `2` so reviewers always receive evidence.)*
