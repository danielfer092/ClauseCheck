"""Hardened zero-cost static repository scanner implementing RepositoryScanner."""

from __future__ import annotations

import ast
import asyncio
import os
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from domain.entities.audit import InlineRepositoryPayload
from domain.entities.prefilter import (
    AiManifestIntent,
    DependencyEntry,
    DocstringEntry,
    DynamicImportCall,
    EnvKeyEntry,
    ExtractedImport,
    RepositoryScanSnapshot,
    ScanWarning,
    ScanWarningCode,
    SdkCallPattern,
    SignalSource,
    UntrustedContext,
)
from domain.exceptions import RepositoryScanError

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

_ENV_TEMPLATE_NAMES: frozenset[str] = frozenset({".env.example", ".env.template", ".env.sample"})
_MANIFEST_NAMES: frozenset[str] = frozenset({"ai-manifest.yaml", "ai-manifest.yml"})
_ENV_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_PKG_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_KNOWN_SDK_CALL_SYMBOLS: frozenset[str] = frozenset(
    {
        "OpenAI",
        "AsyncOpenAI",
        "Anthropic",
        "AsyncAnthropic",
        "Groq",
        "Mistral",
        "ChatOpenAI",
        "ChatAnthropic",
        "ChatGoogleGenerativeAI",
        "GoogleGenerativeAIEmbeddings",
        "DeepFace",
        "FaceAnalysis",
        "YOLO",
    }
)


def _normalize_pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _is_excluded_env_name(name: str) -> bool:
    lower_name = name.lower()
    return lower_name == ".env" or (
        lower_name.startswith(".env.") and lower_name not in _ENV_TEMPLATE_NAMES
    )


def _is_escaping_symlink(path: Path, root_resolved: Path) -> bool:
    if not path.is_symlink():
        return False
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        return True
    return not resolved.is_relative_to(root_resolved)


def _call_symbol_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_symbol_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _parse_requirements_text(
    text: str,
    rel_path: str,
    dependencies: list[DependencyEntry],
) -> None:
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.split("#", maxsplit=1)[0].strip()
        if not stripped or stripped.startswith("-"):
            continue
        match = _PKG_NAME_RE.match(stripped)
        if match:
            dependencies.append(
                DependencyEntry(
                    source_file=rel_path,
                    line_number=line_no,
                    package_name=_normalize_pep503(match.group(1)),
                    source=SignalSource.REQUIREMENTS_TXT,
                )
            )


def _parse_pyproject_text(
    text: str,
    rel_path: str,
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Malformed pyproject.toml: {exc}",
            )
        )
        return

    raw_specs: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            raw_specs.extend(item for item in deps if isinstance(item, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_deps in opt_deps.values():
                if isinstance(group_deps, list):
                    raw_specs.extend(item for item in group_deps if isinstance(item, str))

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_deps in dep_groups.values():
            if isinstance(group_deps, list):
                raw_specs.extend(item for item in group_deps if isinstance(item, str))

    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies")
    if isinstance(poetry_deps, dict):
        for pkg_key in poetry_deps:
            if isinstance(pkg_key, str) and pkg_key.lower() != "python":
                raw_specs.append(pkg_key)

    for spec in raw_specs:
        match = _PKG_NAME_RE.match(spec.strip())
        if match:
            dependencies.append(
                DependencyEntry(
                    source_file=rel_path,
                    package_name=_normalize_pep503(match.group(1)),
                    source=SignalSource.PYPROJECT_TOML,
                )
            )


def _parse_env_template_text(text: str, rel_path: str, env_keys: list[EnvKeyEntry]) -> None:
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_KEY_RE.match(line)
        if match:
            env_keys.append(
                EnvKeyEntry(
                    source_file=rel_path,
                    line_number=line_no,
                    key_name=match.group(1),
                )
            )


def _parse_ai_manifest_text(
    text: str,
    rel_path: str,
    warnings: list[ScanWarning],
) -> tuple[AiManifestIntent | None, dict[str, str]]:
    try:
        loaded: Any = yaml.safe_load(text)
    except yaml.constructor.ConstructorError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.UNSAFE_YAML,
                source_file=rel_path,
                message=f"Unsafe YAML construct rejected in {rel_path}: {exc}",
            )
        )
        return None, {}
    except yaml.YAMLError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Malformed YAML in {rel_path}: {exc}",
            )
        )
        return None, {}

    if not isinstance(loaded, dict):
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Manifest {rel_path} must be a YAML mapping.",
            )
        )
        return None, {}

    def _opt_str(key: str) -> str | None:
        val = loaded.get(key)
        if val is None:
            return None
        if not isinstance(val, str):
            return str(val).strip() or None
        return val.strip() or None

    def _str_list(key: str) -> list[str]:
        val = loaded.get(key)
        if not isinstance(val, list):
            return []
        return [str(item).strip() for item in val if str(item).strip()]

    intent = AiManifestIntent(
        system_name=_opt_str("system_name"),
        intended_purpose=_opt_str("intended_purpose"),
        domain=_opt_str("domain"),
        deployment_context=_opt_str("deployment_context"),
        human_oversight=_opt_str("human_oversight"),
        data_categories=_str_list("data_categories"),
        approved_providers=[p.lower() for p in _str_list("approved_providers")],
        target_jurisdiction=_opt_str("target_jurisdiction"),
    )

    free_text: dict[str, str] = {}
    for field_name in (
        "system_name",
        "intended_purpose",
        "domain",
        "deployment_context",
        "human_oversight",
    ):
        value = getattr(intent, field_name)
        if isinstance(value, str) and value:
            free_text[field_name] = value

    return intent, free_text


def _inspect_python_file(
    file_path: Path,
    rel_path: str,
    imports: list[ExtractedImport],
    dynamic_imports: list[DynamicImportCall],
    sdk_calls: list[SdkCallPattern],
    docstrings: list[DocstringEntry],
    warnings: list[ScanWarning],
) -> bool:
    try:
        source = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.DECODE_ERROR,
                source_file=rel_path,
                message=f"UTF-8 decode error: {exc}",
            )
        )
        return False
    except OSError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.DECODE_ERROR,
                source_file=rel_path,
                message=f"Failed to read file: {exc}",
            )
        )
        return False

    return _inspect_python_source(
        source,
        rel_path,
        imports,
        dynamic_imports,
        sdk_calls,
        docstrings,
        warnings,
    )


def _inspect_python_source(
    source: str,
    rel_path: str,
    imports: list[ExtractedImport],
    dynamic_imports: list[DynamicImportCall],
    sdk_calls: list[SdkCallPattern],
    docstrings: list[DocstringEntry],
    warnings: list[ScanWarning],
) -> bool:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.SYNTAX_ERROR,
                source_file=rel_path,
                line_number=exc.lineno if exc.lineno and exc.lineno >= 1 else None,
                message=f"Python SyntaxError: {exc.msg}",
            )
        )
        return False
    except (ValueError, RecursionError, MemoryError) as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.SYNTAX_ERROR,
                source_file=rel_path,
                message=f"Python AST inspection aborted ({type(exc).__name__}): {exc}",
            )
        )
        return False

    docstring = ast.get_docstring(tree, clean=True)
    if docstring:
        docstrings.append(DocstringEntry(source_file=rel_path, text=docstring[:2000]))

    nodes = list(ast.walk(tree))
    importlib_aliases: set[str] = {"importlib"}
    builtins_aliases: set[str] = {"builtins"}
    dynamic_fn_aliases: set[str] = {"__import__", "import_module"}

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib" and alias.asname:
                    importlib_aliases.add(alias.asname)
                elif alias.name == "builtins" and alias.asname:
                    builtins_aliases.add(alias.asname)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "importlib":
                for alias in node.names:
                    if alias.name == "import_module":
                        dynamic_fn_aliases.add(alias.asname or alias.name)
            elif node.module == "builtins":
                for alias in node.names:
                    if alias.name == "__import__":
                        dynamic_fn_aliases.add(alias.asname or alias.name)

    def _is_dynamic_target(expr: ast.expr | None) -> bool:
        if expr is None:
            return False
        expr_symbol = _call_symbol_name(expr)
        if not expr_symbol:
            return False
        if expr_symbol in dynamic_fn_aliases:
            return True
        if expr_symbol in {f"{name}.import_module" for name in importlib_aliases}:
            return True
        return expr_symbol in {f"{name}.__import__" for name in builtins_aliases}

    for _ in range(3):
        added = False
        for node in nodes:
            if isinstance(node, ast.Assign) and _is_dynamic_target(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id not in dynamic_fn_aliases:
                        dynamic_fn_aliases.add(target.id)
                        added = True
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and _is_dynamic_target(node.value)
                and node.target.id not in dynamic_fn_aliases
            ):
                dynamic_fn_aliases.add(node.target.id)
                added = True
        if not added:
            break

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(
                    ExtractedImport(
                        source_file=rel_path,
                        line_number=node.lineno,
                        module_name=alias.name,
                        imported_names=[],
                    )
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(
                ExtractedImport(
                    source_file=rel_path,
                    line_number=node.lineno,
                    module_name=node.module,
                    imported_names=[alias.name for alias in node.names],
                )
            )
        elif isinstance(node, ast.Call):
            symbol = _call_symbol_name(node.func)
            if not symbol:
                continue
            if (
                symbol in dynamic_fn_aliases
                or symbol.endswith((".__import__", ".import_module"))
                or symbol in {f"{name}.import_module" for name in importlib_aliases}
                or symbol in {f"{name}.__import__" for name in builtins_aliases}
            ):
                target_arg: str | None = None
                if (
                    node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    target_arg = node.args[0].value
                dynamic_imports.append(
                    DynamicImportCall(
                        source_file=rel_path,
                        line_number=node.lineno,
                        call_expression=f"{symbol}(...)",
                        target_arg=target_arg,
                    )
                )
                continue

            leaf = symbol.rsplit(".", maxsplit=1)[-1]
            top = symbol.split(".", maxsplit=1)[0]
            if leaf in _KNOWN_SDK_CALL_SYMBOLS or top == "face_recognition":
                sdk_calls.append(
                    SdkCallPattern(
                        source_file=rel_path,
                        line_number=node.lineno,
                        symbol=leaf if leaf in _KNOWN_SDK_CALL_SYMBOLS else top,
                        evidence=f"{symbol}(...)",
                    )
                )

    return True


def _scan_repository_sync(
    repository_path: str,
    *,
    excluded_dirs: frozenset[str],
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
    dependencies: list[DependencyEntry] = []
    env_keys: list[EnvKeyEntry] = []
    docstrings: list[DocstringEntry] = []
    warnings: list[ScanWarning] = []
    manifest_intent: AiManifestIntent | None = None
    manifest_free_text: dict[str, str] = {}
    readme_excerpt: str | None = None
    scanned_python_files = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in excluded_dirs:
                continue
            candidate_dir = current_dir / dirname
            if _is_escaping_symlink(candidate_dir, root_resolved):
                warnings.append(
                    ScanWarning(
                        code=ScanWarningCode.SYMLINK_OUTSIDE_ROOT,
                        source_file=_rel_posix(candidate_dir, root),
                        message="Skipped directory symlink resolving outside repository root.",
                    )
                )
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            rel_path = _rel_posix(file_path, root)

            if _is_excluded_env_name(filename):
                continue

            if _is_escaping_symlink(file_path, root_resolved):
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
                if _is_excluded_env_name(resolved_target.name):
                    continue

            lower_name = filename.lower()

            is_python = lower_name.endswith(".py")
            is_pyproject = current_dir == root and lower_name == "pyproject.toml"
            is_requirements = lower_name == "requirements.txt" or (
                lower_name.startswith("requirements-") and lower_name.endswith(".txt")
            )
            is_env_template = lower_name in _ENV_TEMPLATE_NAMES
            is_manifest = current_dir == root and lower_name in _MANIFEST_NAMES
            is_readme = current_dir == root and lower_name == "readme.md"

            if not any(
                (
                    is_python,
                    is_pyproject,
                    is_requirements,
                    is_env_template,
                    is_manifest,
                    is_readme,
                )
            ):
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
                if _inspect_python_file(
                    file_path,
                    rel_path,
                    imports,
                    dynamic_imports,
                    sdk_calls,
                    docstrings,
                    warnings,
                ):
                    scanned_python_files += 1
            elif is_pyproject:
                try:
                    _parse_pyproject_text(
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
            elif is_requirements:
                try:
                    _parse_requirements_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        dependencies,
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
                    _parse_env_template_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
                        env_keys,
                    )
                except (OSError, UnicodeDecodeError):
                    pass
            elif is_manifest and manifest_intent is None:
                try:
                    manifest_intent, manifest_free_text = _parse_ai_manifest_text(
                        file_path.read_text(encoding="utf-8"),
                        rel_path,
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

    return RepositoryScanSnapshot(
        repository_root_name=root_resolved.name,
        scanned_python_files=scanned_python_files,
        imports=imports,
        dynamic_imports=dynamic_imports,
        sdk_calls=sdk_calls,
        dependencies=dependencies,
        env_keys=env_keys,
        manifest_intent=manifest_intent,
        warnings=warnings,
        untrusted_context=UntrustedContext(
            readme_excerpt=readme_excerpt,
            manifest_free_text=manifest_free_text,
            module_docstrings=docstrings,
        ),
    )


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
        dependencies: list[DependencyEntry] = []
        env_keys: list[EnvKeyEntry] = []
        docstrings: list[DocstringEntry] = []
        warnings: list[ScanWarning] = []
        manifest_intent: AiManifestIntent | None = None
        manifest_free_text: dict[str, str] = {}
        readme_excerpt: str | None = None
        scanned_python_files = 0

        for artifact in sorted(payload.files, key=lambda item: item.path):
            rel_path = artifact.path
            filename = rel_path.rsplit("/", maxsplit=1)[-1]
            lower_name = filename.lower()
            is_root = "/" not in rel_path

            if _is_excluded_env_name(filename):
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
                if _inspect_python_source(
                    artifact.content,
                    rel_path,
                    imports,
                    dynamic_imports,
                    sdk_calls,
                    docstrings,
                    warnings,
                ):
                    scanned_python_files += 1
            elif is_root and lower_name == "pyproject.toml":
                _parse_pyproject_text(artifact.content, rel_path, dependencies, warnings)
            elif lower_name == "requirements.txt" or (
                lower_name.startswith("requirements-") and lower_name.endswith(".txt")
            ):
                _parse_requirements_text(artifact.content, rel_path, dependencies)
            elif lower_name in _ENV_TEMPLATE_NAMES:
                _parse_env_template_text(artifact.content, rel_path, env_keys)
            elif is_root and lower_name in _MANIFEST_NAMES and manifest_intent is None:
                manifest_intent, manifest_free_text = _parse_ai_manifest_text(
                    artifact.content,
                    rel_path,
                    warnings,
                )
            elif is_root and lower_name == "readme.md" and readme_excerpt is None:
                readme_excerpt = artifact.content[: self._max_readme_chars]

        return RepositoryScanSnapshot(
            repository_root_name=payload.repository_name,
            scanned_python_files=scanned_python_files,
            imports=imports,
            dynamic_imports=dynamic_imports,
            sdk_calls=sdk_calls,
            dependencies=dependencies,
            env_keys=env_keys,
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
        max_file_bytes: int = 1_048_576,
        max_readme_chars: int = 8_000,
    ) -> None:
        self._excluded_dirs = excluded_dirs
        self._max_file_bytes = max_file_bytes
        self._max_readme_chars = max_readme_chars

    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        """Asynchronously execute static repository inspection in a worker thread."""
        return await asyncio.to_thread(
            _scan_repository_sync,
            repository_path,
            excluded_dirs=self._excluded_dirs,
            max_file_bytes=self._max_file_bytes,
            max_readme_chars=self._max_readme_chars,
        )
