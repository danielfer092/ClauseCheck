"""Use case for executing pre-filtered, grounded compliance audits."""

from __future__ import annotations

from datetime import UTC, datetime

from application.dtos.audit import RunComplianceAuditRequest
from domain.entities.audit import AuditReport, InlineRepositoryPayload
from domain.entities.prefilter import PrefilterAssessment
from domain.exceptions import AuditEngineError
from domain.ports.audit_engine import AuditEngine
from domain.ports.repository_scanner import (
    InlineArtifactScanner,
    RepositoryScanner,
    SourceExcerptExtractor,
)
from domain.services.prefilter_evaluator import evaluate_prefilter_snapshot

_MAX_EXCERPT_FILES = 15
_MAX_EXCERPT_CHARS_PER_FILE = 4_000
_MAX_TOTAL_EXCERPT_CHARS = 12_000
_FALLBACK_POLYGLOT_SUFFIXES: tuple[str, ...] = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
)
_FALLBACK_MANIFEST_NAMES: frozenset[str] = frozenset({"package.json", "pyproject.toml"})
_INLINE_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "dist",
        "build",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
    }
)
_VENV_CANDIDATE_DIRS: frozenset[str] = frozenset({"env", "venv", ".venv"})


class RunComplianceAuditUseCase:
    """Orchestrates pre-filter acquisition, zero-cost short-circuiting, and AuditEngine."""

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

    async def execute(self, request: RunComplianceAuditRequest) -> AuditReport:
        """Resolve pre-filter assessment and execute the compliance audit workflow."""
        effective_date = request.audit_date or datetime.now(UTC).date()
        assessment, code_excerpts = await self._resolve_inputs(request)
        return await self._audit_engine.run_audit(
            tenant_id=request.tenant_id,
            audit_date=effective_date,
            assessment=assessment,
            code_excerpts=code_excerpts,
            force_llm_audit=request.force_llm_audit,
            surface=request.surface,
        )

    async def _resolve_inputs(
        self,
        request: RunComplianceAuditRequest,
    ) -> tuple[PrefilterAssessment, list[tuple[str, str]]]:
        if request.prefilter_assessment is not None:
            return request.prefilter_assessment, []

        if request.inline_payload is not None:
            if self._inline_scanner is None:
                raise AuditEngineError(
                    "inline_scanner is required when auditing an inline_payload."
                )
            snapshot = await self._inline_scanner.scan_inline(request.inline_payload)
            assessment = evaluate_prefilter_snapshot(
                snapshot,
                tenant_approved_providers=request.tenant_approved_providers,
            )
            include_fallback = request.force_llm_audit and not assessment.signals
            return assessment, _extract_inline_excerpts(
                request.inline_payload,
                include_fallback_sources=include_fallback,
            )

        if request.repository_path is not None:
            if self._local_scanner is None:
                raise AuditEngineError("local_scanner is required when auditing a repository_path.")
            snapshot = await self._local_scanner.scan(request.repository_path)
            assessment = evaluate_prefilter_snapshot(
                snapshot,
                tenant_approved_providers=request.tenant_approved_providers,
            )
            code_excerpts: list[tuple[str, str]] = []
            if (
                request.force_llm_audit
                and not assessment.signals
                and self._excerpt_extractor is not None
            ):
                code_excerpts = await self._excerpt_extractor.extract_fallback_excerpts(
                    request.repository_path,
                    max_files=_MAX_EXCERPT_FILES,
                    max_chars_per_file=_MAX_EXCERPT_CHARS_PER_FILE,
                    max_total_chars=_MAX_TOTAL_EXCERPT_CHARS,
                )
            return assessment, code_excerpts

        raise AuditEngineError("No audit input source was provided.")


def _is_fallback_inline_source(path: str) -> bool:
    filename = path.rsplit("/", maxsplit=1)[-1].lower()
    if filename == ".env" or filename.startswith(".env."):
        return False
    if filename in _FALLBACK_MANIFEST_NAMES:
        return True
    if filename.startswith("requirements") and filename.endswith(".txt"):
        return True
    return filename.endswith(_FALLBACK_POLYGLOT_SUFFIXES)


def _collect_confirmed_inline_venvs(payload: InlineRepositoryPayload) -> set[tuple[str, ...]]:
    confirmed: set[tuple[str, ...]] = set()
    for artifact in payload.files:
        parts = tuple(artifact.path.split("/"))
        if (
            len(parts) >= 2
            and parts[-1].lower() == "pyvenv.cfg"
            and parts[-2] in _VENV_CANDIDATE_DIRS
        ):
            confirmed.add(parts[:-1])
    return confirmed


def _is_excluded_inline_artifact(
    path: str,
    confirmed_venv_prefixes: set[tuple[str, ...]],
) -> bool:
    parts = path.split("/")
    filename = parts[-1].lower()
    if filename == ".env" or filename.startswith(".env."):
        return True
    dir_parts = tuple(parts[:-1])
    if any(part in _INLINE_EXCLUDED_DIRS for part in dir_parts):
        return True
    return any(dir_parts[:idx] in confirmed_venv_prefixes for idx in range(1, len(dir_parts) + 1))


def _extract_inline_excerpts(
    payload: InlineRepositoryPayload,
    *,
    include_fallback_sources: bool = False,
) -> list[tuple[str, str]]:
    excerpts: list[tuple[str, str]] = []
    remaining_chars = _MAX_TOTAL_EXCERPT_CHARS
    sorted_files = sorted(payload.files, key=lambda item: item.path)
    confirmed_venv_prefixes = _collect_confirmed_inline_venvs(payload)

    def _append_excerpt(path: str, content: str) -> None:
        nonlocal remaining_chars
        if len(excerpts) >= _MAX_EXCERPT_FILES or remaining_chars <= 0:
            return
        limit = min(_MAX_EXCERPT_CHARS_PER_FILE, remaining_chars)
        snippet = content[:limit]
        if not snippet:
            return
        excerpts.append((path, snippet))
        remaining_chars -= len(snippet)

    for artifact in sorted_files:
        if _is_excluded_inline_artifact(artifact.path, confirmed_venv_prefixes):
            continue
        if artifact.path.lower().endswith(".py"):
            _append_excerpt(artifact.path, artifact.content)

    if include_fallback_sources:
        for artifact in sorted_files:
            if _is_excluded_inline_artifact(artifact.path, confirmed_venv_prefixes):
                continue
            if not artifact.path.lower().endswith(".py") and _is_fallback_inline_source(
                artifact.path
            ):
                _append_excerpt(artifact.path, artifact.content)

    return excerpts
