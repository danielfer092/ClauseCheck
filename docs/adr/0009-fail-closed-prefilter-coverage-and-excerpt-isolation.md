# ADR-0009: Fail-Closed Pre-Filter Coverage Escalation and Isolated Excerpt Extraction

- **Status:** Accepted
- **Date:** 2026-12-17
- **Feature / Sprint:** `007-prefilter-hardening-and-fail-closed` (Sprint 7)
- **Related:**
  - [ADR-0001: Hexagonal Architecture and Domain Purity](./0001-hexagonal-architecture-and-domain-purity.md)
  - [ADR-0004: Zero-Cost AST Pre-Filter Before LLM Invocation](./0004-zero-cost-ast-prefilter-before-llm-invocation.md)
  - [ADR-0005: Random-Nonce XML Guardrails and Fail-Closed Citation Grounding](./0005-random-nonce-xml-guardrails-and-fail-closed-grounding.md)

---

## Context and Problem Statement

Red-team exercises (`repo_fallos_ocultos_v2` and `repo_evasion_redteam`) demonstrated two architectural gaps in ClauseCheck's zero-cost pre-filter and `--force-llm` audit workflow:

1. **Silent False-Clean Triage Under Incomplete Coverage:** Coverage-impairing scanner warnings (`DECODE_ERROR`, `FILE_TOO_LARGE`, `SYNTAX_ERROR`, `SYMLINK_OUTSIDE_ROOT`, `MALFORMED_MANIFEST`, `UNSAFE_YAML`, or skipped directories containing Python source) previously allowed `evaluate_prefilter_snapshot()` to return `needs_human_review=False` whenever `signals == []`.
2. **Empty Code Context Under `--force-llm`:** Auditing a local `repository_path` with `force_llm_audit=True` and `signals == []` passed `code_excerpts=[]` to the audit engine because the application layer had no read-only port for bounded source excerpt extraction.

## Decision

1. **Unconditional Fail-Closed Coverage Escalation Decoupled from `€0` LLM Short-Circuiting:**
   - `evaluate_prefilter_snapshot()` evaluates coverage-impairing `ScanWarning` codes unconditionally outside `if requires_llm_audit:`, forcing `needs_human_review=True` with deterministic `escalation_reasons`.
   - `requires_llm_audit` remains `False` when `signals == []`, preserving zero-cost `€0` short-circuiting while preventing silent clean certifications on partially scanned repositories.
   - Safe directory pruning verifies `pyvenv.cfg` before excluding `env`/`venv`/`.venv` and emits `EXCLUDED_DIR_WITH_CODE` when `build`/`dist` hide Python source files.

2. **Port-Isolated `--force-llm` Source Excerpt Fallback (`SourceExcerptExtractor`):**
   - `src/domain/ports/repository_scanner.py` defines `@runtime_checkable class SourceExcerptExtractor(Protocol)`, implemented in `LocalRepositoryScanner` (`src/infrastructure/scanners/`), keeping all filesystem traversal, `tokenize.open()` PEP 263 decoding, `.env*` exclusion, and symlink containment strictly inside `src/infrastructure/`.
   - `RunComplianceAuditUseCase` invokes `extract_fallback_excerpts()` (`max_files=15`, `max_chars_per_file=4_000`, `max_total_chars=12_000`) only when `force_llm_audit=True` and `not assessment.signals`, routing all extracted snippets through `PromptGuardrail` (`<scanned_code_{nonce}>...</scanned_code_{nonce}>`) per `ADR-0005`.

## Consequences

- **Positive:** Eliminates silent blind spots on corrupt, oversized, non-UTF-8, or obfuscated repositories at `€0` extra LLM cost when no signals fire, and equips `--force-llm` with OWASP-sandboxed source context without violating `ADR-0001`.
- **Negative / Trade-offs:** Repositories with unreadable/oversized files or Python code inside `build/`/`dist/` require human review triage even when no AI signals are detected; `--force-llm` surfaces a deterministic bounded slice (`<= 12_000` chars) rather than full-repo text.
