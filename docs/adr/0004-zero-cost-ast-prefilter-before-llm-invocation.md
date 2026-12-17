# ADR-0004: Zero-Cost Deterministic AST Pre-Filter Before LLM Invocation

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Invoking generative LLMs on every file of a target repository incurs unnecessary API cost, latency, and exposure to Indirect Prompt Injection embedded inside repository documentation (`README.md`, docstrings, manifests).

## Decision
1. Execute a deterministic, zero-cost (`€0`) static scanner (`RepositoryScanner`) prior to any LLM audit step, inspecting `.py` files exclusively via `ast.parse` (never importing or executing target code), dependency manifests (`pyproject.toml`, `requirements.txt`), and environment templates (`.env.example`, extracting variable names only and ignoring `.env` files).
2. Flag `needs_human_review=True` deterministically when functional/business context is missing or ambiguous.
3. Label all free-text repository documentation (`README.md`, `ai-manifest.yaml`, docstrings) as `untrusted_context` so downstream Sprint 3 guardrails isolate it from system instructions.

## Alternatives Discarded
- **Sending raw repository files directly to an LLM:** Rejected due to high token cost on non-AI codebases, non-deterministic triage, and direct prompt-injection surface.
- **Dynamic inspection (`importlib` / `inspect`):** Rejected because importing untrusted target repositories executes arbitrary module-level code.

## Consequences
- **Positive:** Eliminates LLM spend on repositories without AI/high-risk signals, prevents code execution during scanning, and establishes a clean trust boundary for Sprint 3 OWASP guardrails.
- **Negative:** Obfuscated or dynamically loaded imports (`__import__`) require explicit AST call-pattern rules or human-review escalation.

## Sprint 7 Amendment
- Extended by [ADR-0009](./0009-fail-closed-prefilter-coverage-and-excerpt-isolation.md) to enforce unconditional `needs_human_review=True` on incomplete scan coverage (even with `signals == []`), PEP 263 `tokenize.open()` decoding, `pyvenv.cfg` virtualenv pruning checks, monorepo/`-r`/`package.json` inspection, raw HTTP Shadow AI endpoint detection, and `SourceExcerptExtractor` fallback isolation for `--force-llm`.