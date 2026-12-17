"""Hardened zero-cost static repository scanner implementing RepositoryScanner."""

from __future__ import annotations

import asyncio
import os
import tokenize
from pathlib import Path
from typing import Final

from domain.entities.audit import InlineRepositoryPayload
from domain.entities.prefilter import (
    AiManifestIntent,
    DependencyEntry,
    DocstringEntry,
    DynamicImportCall,
    EnvKeyEntry,
    ExtractedImport,
    HttpEndpointCall,
    RepositoryScanSnapshot,
    ScanWarning,
    ScanWarningCode,
    SdkCallPattern,
    UntrustedContext,
)
from domain.exceptions import RepositoryScanError
from infrastructure.scanners.ast_inspector import inspect_python_file, inspect_python_source
from infrastructure.scanners.manifest_parsers import (
    ENV_TEMPLATE_NAMES,
    aggregate_ai_manifests,
    is_escaping_symlink,
    is_excluded_env_name,
    is_manifest_name,
    is_package_json_name,
    is_pyproject_name,
    is_requirements_name,
    parse_ai_manifest_text,
    parse_env_template_text,
    parse_package_json_text,
    parse_pyproject_text,
    parse_requirements_file_disk,
    parse_requirements_inline,
)

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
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

_VIRTUALENV_CANDIDATE_DIRS: Final[frozenset[str]] = frozenset({"env", "venv", ".venv"})
_BUILD_ARTIFACT_DIRS: Final[frozenset[str]] = frozenset({"build", "dist"})
_ALWAYS_EXCLUDED_DIRS: Final[frozenset[str]] = (
    DEFAULT_EXCLUDED_DIRS - _VIRTUALENV_CANDIDATE_DIRS - _BUILD_ARTIFACT_DIRS
)
_FALLBACK_POLYGLOT_SUFFIXES: Final[tuple[str, ...]] = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
)


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _is_real_virtualenv(candidate_dir: Path, root_resolved: Path) -> bool:
    cfg_path = candidate_dir / "pyvenv.cfg"
    if is_escaping_symlink(cfg_path, root_resolved):
        return False
    try:
        return cfg_path.is_file()
    except OSError:
        return False


def _dir_contains_python_source(
    directory: Path,
    root_resolved: Path,
    *,
    max_entries: int,
) -> tuple[bool, bool]:
    visited = 0
    for dirpath, dirnames, filenames in os.walk(directory, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            visited += 1
            if visited > max_entries:
                return False, True
            sub = current / dirname
            if dirname not in _ALWAYS_EXCLUDED_DIRS and not is_escaping_symlink(sub, root_resolved):
                kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            visited += 1
            if visited > max_entries:
                return False, True
            lower = filename.lower()
            if lower.endswith(".py") or lower == "__init__.py":
                return True, False
    return False, False


def _should_prune_directory(
    candidate_dir: Path,
    dirname: str,
    *,
    root: Path,
    root_resolved: Path,
    excluded_dirs: frozenset[str],
    scan_non_venv_env_dirs: bool,
    warnings: list[ScanWarning] | None,
) -> bool:
    if is_escaping_symlink(candidate_dir, root_resolved):
        if warnings is not None:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.SYMLINK_OUTSIDE_ROOT,
                    source_file=_rel_posix(candidate_dir, root),
                    message="Skipped directory symlink resolving outside repository root.",
                )
            )
        return True

    if dirname not in excluded_dirs:
        return False

    if dirname in _VIRTUALENV_CANDIDATE_DIRS:
        if _is_real_virtualenv(candidate_dir, root_resolved):
            return True
        has_python, budget_exceeded = _dir_contains_python_source(
            candidate_dir, root_resolved, max_entries=512
        )
        if has_python and scan_non_venv_env_dirs:
            return False
        if (has_python or budget_exceeded) and warnings is not None:
            reason = (
                "contains Python files without pyvenv.cfg"
                if has_python
                else "exceeded inspection entry budget without pyvenv.cfg"
            )
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.EXCLUDED_DIR_WITH_CODE,
                    source_file=_rel_posix(candidate_dir, root),
                    message=(
                        f"Excluded directory {dirname!r} {reason}; static coverage is incomplete."
                    ),
                )
            )
        return True

    if dirname in _BUILD_ARTIFACT_DIRS:
        if warnings is not None:
            has_python, budget_exceeded = _dir_contains_python_source(
                candidate_dir, root_resolved, max_entries=256
            )
            if has_python or budget_exceeded:
                reason = (
                    "contains Python source files"
                    if has_python
                    else "exceeded inspection entry budget"
                )
                warnings.append(
                    ScanWarning(
                        code=ScanWarningCode.EXCLUDED_DIR_WITH_CODE,
                        source_file=_rel_posix(candidate_dir, root),
                        message=(
                            f"Excluded directory {dirname!r} {reason}; "
                            "static coverage is incomplete."
                        ),
                    )
                )
        return True

    return True


def _scan_repository_sync(
    repository_path: str,
    *,
    excluded_dirs: frozenset[str],
    scan_non_venv_env_dirs: bool,
    max_file_bytes: int,
    max_readme_chars: int,
) -> RepositoryScanSnapshot:
    if not isinstance(repository_path, str) or not repository_path.strip():
        raise RepositoryScanError("repository_path must be a non-empty string.")

    root = Path(repository_path)
    if not root.exists() or not root.is_dir():
        raise RepositoryScanError(f"Invalid repository root directory: {repository_path!r}.")

    root_resolved = root.resolve()
    imports: list[ExtractedImport] = []
    dynamic_imports: list[DynamicImportCall] = []
    sdk_calls: list[SdkCallPattern] = []
    http_endpoints: list[HttpEndpointCall] = []
    dependencies: list[DependencyEntry] = []
    env_keys: list[EnvKeyEntry] = []
    docstrings: list[DocstringEntry] = []
    warnings: list[ScanWarning] = []
    collected_manifests: list[tuple[str, AiManifestIntent, dict[str, str]]] = []
    parsed_req_files: set[str] = set()
    readme_excerpt: str | None = None
    scanned_python_files = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            candidate_dir = current_dir / dirname
            if _should_prune_directory(
                candidate_dir,
                dirname,
                root=root,
                root_resolved=root_resolved,
                excluded_dirs=excluded_dirs,
                scan_non_venv_env_dirs=scan_non_venv_env_dirs,
                warnings=warnings,
            ):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            rel_path = _rel_posix(file_path, root)

            if is_excluded_env_name(filename):
                continue

            if is_escaping_symlink(file_path, root_resolved):
                warnings.append(
                    ScanWarning(
                        code=ScanWarningCode.SYMLINK_OUTSIDE_ROOT,
                        source_file=rel_path,
                        message="Skipped file symlink resolving outside repository root.",
                    )
                )
                continue

            if file_path.is_symlink():
                try:
                    resolved_target = file_path.resolve(strict=False)
                except OSError:
                    continue
                if is_excluded_env_name(resolved_target.name):
                    continue

            lower_name = filename.lower()
            is_python = lower_name.endswith(".py")
            is_pyproject = is_pyproject_name(lower_name)
            is_requirements = is_requirements_name(lower_name)
            is_package_json = is_package_json_name(lower_name)
            is_env_template = lower_name in ENV_TEMPLATE_NAMES
            is_manifest = is_manifest_name(lower_name)
            is_readme = current_dir == root and lower_name == "readme.md"

            if not any(
                (
                    is_python,
                    is_pyproject,
                    is_requirements,
                    is_package_json,
                    is_env_template,
                    is_manifest,
                    is_readme,
                )
            ):
                continue

            if is_requirements:
                if rel_path not in parsed_req_files:
                    parse_requirements_file_disk(
                        file_path,
                        root_resolved,
                        dependencies,
                        warnings,
                        max_file_bytes=max_file_bytes,
                        parsed_files=parsed_req_files,
                    )
                continue

            try:
                file_size = file_path.stat().st_size
            except OSError:
                continue

            if file_size > max_file_bytes:
                warnings.append(
                    ScanWarning(
                        code=ScanWarningCode.FILE_TOO_LARGE,
                        source_file=rel_path,
                        message=f"File exceeds {max_file_bytes} bytes limit ({file_size} bytes).",
                    )
                )
                continue

            if is_python:
                if inspect_python_file(
                    file_path,
                    rel_path,
                    imports,
                    dynamic_imports,
                    sdk_calls,
                    http_endpoints,
                    docstrings,
                    warnings,
                ):
                    scanned_python_files += 1
            elif is_pyproject:
                try:
                    parse_pyproject_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        dependencies,
                        warnings,
                    )
                except (OSError, UnicodeDecodeError) as exc:
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.DECODE_ERROR,
                            source_file=rel_path,
                            message=f"Failed to read {rel_path}: {exc}",
                        )
                    )
            elif is_package_json:
                try:
                    parse_package_json_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        dependencies,
                        warnings,
                    )
                except (OSError, UnicodeDecodeError) as exc:
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.DECODE_ERROR,
                            source_file=rel_path,
                            message=f"Failed to read {rel_path}: {exc}",
                        )
                    )
            elif is_env_template:
                try:
                    parse_env_template_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        env_keys,
                    )
                except (OSError, UnicodeDecodeError):
                    pass
            elif is_manifest:
                try:
                    parsed_intent, parsed_free_text = parse_ai_manifest_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        warnings,
                    )
                    if parsed_intent is not None:
                        collected_manifests.append((rel_path, parsed_intent, parsed_free_text))
                except (OSError, UnicodeDecodeError) as exc:
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.DECODE_ERROR,
                            source_file=rel_path,
                            message=f"Failed to read {rel_path}: {exc}",
                        )
                    )
            elif is_readme and readme_excerpt is None:
                try:
                    readme_excerpt = file_path.read_text(encoding="utf-8")[:max_readme_chars]
                except (OSError, UnicodeDecodeError) as exc:
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.DECODE_ERROR,
                            source_file=rel_path,
                            message=f"Failed to read {rel_path}: {exc}",
                        )
                    )

    manifest_intent, manifest_free_text = aggregate_ai_manifests(collected_manifests)

    return RepositoryScanSnapshot(
        repository_root_name=root_resolved.name,
        scanned_python_files=scanned_python_files,
        imports=imports,
        dynamic_imports=dynamic_imports,
        sdk_calls=sdk_calls,
        dependencies=dependencies,
        env_keys=env_keys,
        http_endpoints=http_endpoints,
        manifest_intent=manifest_intent,
        warnings=warnings,
        untrusted_context=UntrustedContext(
            readme_excerpt=readme_excerpt,
            manifest_free_text=manifest_free_text,
            module_docstrings=docstrings,
        ),
    )


def _extract_fallback_excerpts_sync(
    repository_path: str,
    *,
    excluded_dirs: frozenset[str],
    scan_non_venv_env_dirs: bool,
    max_file_bytes: int,
    max_files: int,
    max_chars_per_file: int,
    max_total_chars: int,
) -> list[tuple[str, str]]:
    if not isinstance(repository_path, str) or not repository_path.strip():
        raise RepositoryScanError("repository_path must be a non-empty string.")

    root = Path(repository_path)
    if not root.exists() or not root.is_dir():
        raise RepositoryScanError(f"Invalid repository root directory: {repository_path!r}.")

    root_resolved = root.resolve()
    candidates: list[tuple[int, str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            candidate_dir = current_dir / dirname
            if _should_prune_directory(
                candidate_dir,
                dirname,
                root=root,
                root_resolved=root_resolved,
                excluded_dirs=excluded_dirs,
                scan_non_venv_env_dirs=scan_non_venv_env_dirs,
                warnings=None,
            ):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            if is_excluded_env_name(filename) or is_escaping_symlink(file_path, root_resolved):
                continue
            if file_path.is_symlink():
                try:
                    if is_excluded_env_name(file_path.resolve(strict=False).name):
                        continue
                except OSError:
                    continue

            lower_name = filename.lower()
            tier: int | None = None
            if lower_name.endswith(".py"):
                tier = 1
            elif (
                lower_name.endswith(_FALLBACK_POLYGLOT_SUFFIXES)
                or is_package_json_name(lower_name)
                or is_pyproject_name(lower_name)
                or is_requirements_name(lower_name)
            ):
                tier = 2

            if tier is None:
                continue

            try:
                file_size = file_path.stat().st_size
            except OSError:
                continue
            if file_size <= 0 or file_size > max_file_bytes:
                continue

            candidates.append((tier, _rel_posix(file_path, root), file_path))

    candidates.sort(key=lambda item: (item[0], item[1]))
    excerpts: list[tuple[str, str]] = []
    remaining_chars = max(0, max_total_chars)

    for tier, rel_path, file_path in candidates:
        if len(excerpts) >= max_files or remaining_chars <= 0:
            break
        try:
            if tier == 1:
                with tokenize.open(file_path) as handle:
                    text = handle.read()
            else:
                text = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, LookupError, SyntaxError):
            continue

        limit = min(max_chars_per_file, remaining_chars)
        snippet = text[:limit]
        if not snippet:
            continue
        excerpts.append((rel_path, snippet))
        remaining_chars -= len(snippet)

    return excerpts


class InMemoryArtifactScanner:
    """Zero-disk static Python scanner for bounded in-memory repository payloads."""

    def __init__(
        self,
        *,
        max_file_bytes: int = 262_144,
        max_readme_chars: int = 8_000,
    ) -> None:
        self._max_file_bytes = max_file_bytes
        self._max_readme_chars = max_readme_chars

    async def scan_inline(self, payload: InlineRepositoryPayload) -> RepositoryScanSnapshot:
        """Analyze inline Python AST, manifests, and env templates without disk access."""
        imports: list[ExtractedImport] = []
        dynamic_imports: list[DynamicImportCall] = []
        sdk_calls: list[SdkCallPattern] = []
        http_endpoints: list[HttpEndpointCall] = []
        dependencies: list[DependencyEntry] = []
        env_keys: list[EnvKeyEntry] = []
        docstrings: list[DocstringEntry] = []
        warnings: list[ScanWarning] = []
        collected_manifests: list[tuple[str, AiManifestIntent, dict[str, str]]] = []
        parsed_req_files: set[str] = set()
        readme_excerpt: str | None = None
        scanned_python_files = 0

        sorted_artifacts = sorted(payload.files, key=lambda item: item.path)
        confirmed_venv_prefixes: set[tuple[str, ...]] = set()
        for artifact in sorted_artifacts:
            parts = tuple(artifact.path.split("/"))
            if (
                len(parts) >= 2
                and parts[-1].lower() == "pyvenv.cfg"
                and parts[-2] in _VIRTUALENV_CANDIDATE_DIRS
            ):
                confirmed_venv_prefixes.add(parts[:-1])

        def _classify_inline_dir(
            dir_parts: tuple[str, ...],
        ) -> tuple[bool, str | None, str | None]:
            for idx, part in enumerate(dir_parts):
                if part in _ALWAYS_EXCLUDED_DIRS or dir_parts[: idx + 1] in confirmed_venv_prefixes:
                    return True, None, None
                if part in _BUILD_ARTIFACT_DIRS:
                    return True, "/".join(dir_parts[: idx + 1]), part
            return False, None, None

        inline_map: dict[str, str] = {}
        for artifact in sorted_artifacts:
            dir_parts = tuple(artifact.path.split("/")[:-1])
            filename = artifact.path.rsplit("/", maxsplit=1)[-1]
            excluded, _, _ = _classify_inline_dir(dir_parts)
            if excluded or is_excluded_env_name(filename):
                continue
            inline_map[artifact.path] = artifact.content

        warned_build_dirs: set[str] = set()
        for artifact in sorted_artifacts:
            rel_path = artifact.path
            dir_parts = tuple(rel_path.split("/")[:-1])
            filename = rel_path.rsplit("/", maxsplit=1)[-1]
            lower_name = filename.lower()
            excluded, build_dir_rel, build_dir_name = _classify_inline_dir(dir_parts)
            if excluded:
                if (
                    build_dir_rel is not None
                    and build_dir_name is not None
                    and (lower_name.endswith(".py") or lower_name == "__init__.py")
                    and build_dir_rel not in warned_build_dirs
                ):
                    warned_build_dirs.add(build_dir_rel)
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.EXCLUDED_DIR_WITH_CODE,
                            source_file=build_dir_rel,
                            message=(
                                f"Excluded directory {build_dir_name!r} contains Python source "
                                "files; static coverage is incomplete."
                            ),
                        )
                    )
                continue

            is_root = "/" not in rel_path

            if is_excluded_env_name(filename):
                continue

            if is_requirements_name(lower_name):
                if rel_path not in parsed_req_files:
                    parse_requirements_inline(
                        rel_path,
                        inline_map,
                        dependencies,
                        warnings,
                        max_file_bytes=self._max_file_bytes,
                        parsed_files=parsed_req_files,
                    )
                continue

            file_size = len(artifact.content.encode("utf-8"))
            if file_size > self._max_file_bytes:
                warnings.append(
                    ScanWarning(
                        code=ScanWarningCode.FILE_TOO_LARGE,
                        source_file=rel_path,
                        message=(
                            f"File exceeds {self._max_file_bytes} bytes limit ({file_size} bytes)."
                        ),
                    )
                )
                continue

            if lower_name.endswith(".py"):
                if inspect_python_source(
                    artifact.content,
                    rel_path,
                    imports,
                    dynamic_imports,
                    sdk_calls,
                    http_endpoints,
                    docstrings,
                    warnings,
                ):
                    scanned_python_files += 1
            elif is_pyproject_name(lower_name):
                parse_pyproject_text(artifact.content, rel_path, dependencies, warnings)
            elif is_package_json_name(lower_name):
                parse_package_json_text(artifact.content, rel_path, dependencies, warnings)
            elif lower_name in ENV_TEMPLATE_NAMES:
                parse_env_template_text(artifact.content, rel_path, env_keys)
            elif is_manifest_name(lower_name):
                parsed_intent, parsed_free_text = parse_ai_manifest_text(
                    artifact.content,
                    rel_path,
                    warnings,
                )
                if parsed_intent is not None:
                    collected_manifests.append((rel_path, parsed_intent, parsed_free_text))
            elif is_root and lower_name == "readme.md" and readme_excerpt is None:
                readme_excerpt = artifact.content[: self._max_readme_chars]

        manifest_intent, manifest_free_text = aggregate_ai_manifests(collected_manifests)

        return RepositoryScanSnapshot(
            repository_root_name=payload.repository_name,
            scanned_python_files=scanned_python_files,
            imports=imports,
            dynamic_imports=dynamic_imports,
            sdk_calls=sdk_calls,
            dependencies=dependencies,
            env_keys=env_keys,
            http_endpoints=http_endpoints,
            manifest_intent=manifest_intent,
            warnings=warnings,
            untrusted_context=UntrustedContext(
                readme_excerpt=readme_excerpt,
                manifest_free_text=manifest_free_text,
                module_docstrings=docstrings,
            ),
        )


class LocalRepositoryScanner:
    """Zero-cost hardened static Python repository scanner."""

    def __init__(
        self,
        *,
        excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
        scan_non_venv_env_dirs: bool = True,
        max_file_bytes: int = 1_048_576,
        max_readme_chars: int = 8_000,
    ) -> None:
        self._excluded_dirs = excluded_dirs
        self._scan_non_venv_env_dirs = scan_non_venv_env_dirs
        self._max_file_bytes = max_file_bytes
        self._max_readme_chars = max_readme_chars

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        """Asynchronously execute static repository inspection in a worker thread."""
        return await asyncio.to_thread(
            _scan_repository_sync,
            repository_path,
            excluded_dirs=self._excluded_dirs,
            scan_non_venv_env_dirs=self._scan_non_venv_env_dirs,
            max_file_bytes=self._max_file_bytes,
            max_readme_chars=self._max_readme_chars,
        )

    async def extract_fallback_excerpts(
        self,
        repository_path: str,
        *,
        max_files: int = 15,
        max_chars_per_file: int = 4_000,
        max_total_chars: int = 12_000,
    ) -> list[tuple[str, str]]:
        """Extract prioritized, bounded, secret-free source excerpts for --force-llm audits."""
        return await asyncio.to_thread(
            _extract_fallback_excerpts_sync,
            repository_path,
            excluded_dirs=self._excluded_dirs,
            scan_non_venv_env_dirs=self._scan_non_venv_env_dirs,
            max_file_bytes=self._max_file_bytes,
            max_files=max_files,
            max_chars_per_file=max_chars_per_file,
            max_total_chars=max_total_chars,
        )
